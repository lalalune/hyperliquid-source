"""Compare the rocksdb::Error and anyhow error tables of node #115 with a build.

Static analysis only: the captured binary is read as data and never run.

  match.py --build DIR     write the probe workspace to DIR and build it
  match.py --objects DIR   walk the built tables against #115, write comparison.json
  match.py --verify        recheck comparison.json and bodies.bin against #115
  match.py --register      register the compared functions that no window covers yet
  match.py --tables DIR    rerun the walk on a build in DIR and write tables.bin and tables.json
  match.py --data          register the six compared tables as .data.rel.ro data windows

The walk starts at the ErrorVTable that anyhow::Error::from passes for
rocksdb::Error and follows relocations: table slot to function, function to
table. A function is therefore placed by its slot, not by searching its bytes.
"""
import argparse, json, struct, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from objects import HERE, ROOT, SHA, Node, Object, build, digest  # noqa: E402
from byte_progress import compare  # noqa: E402

FIRST = 0x6408ba0
DATA, TEXT = ".data.rel.ro", ".text"


class Walk:
    def __init__(self, directory):
        self.node = Node()
        paths = sorted(directory.glob("target/release/deps/probe*.rcgu.o"))
        self.objects = [Object(p) for p in paths if p.read_bytes()[:4] == b"\x7fELF"]
        self.exported = dict()
        for o in self.objects:
            for s in o.symbols:
                if s[2] and s[3]:
                    self.exported[s[0]] = (o, s)
        self.done, self.tables, self.functions = dict(), [], []
        self.table_bodies = dict()

    def resolve(self, obj, index):
        s = obj.symbols[index]
        return (obj, s) if s[3] else self.exported.get(s[0], (None, s))

    def entry(self):
        """The one 48-byte table nearest to From<rocksdb::Error> for anyhow::Error."""
        marks = ("anyhow", "core..convert..From$LT$E$GT$", "4from")
        (obj, sym), = [v for k, v in self.exported.items() if all(m in k for m in marks)]
        stack, seen, found = [(obj, sym[3])], set(), set()
        while not found:
            obj, section = stack.pop(0)
            if (id(obj), section) in seen:
                continue
            seen.add((id(obj), section))
            for _, _, index, _ in obj.relocations.get(section, []):
                o, s = self.resolve(obj, index)
                if o and o.names[s[3]].startswith(DATA) and len(o.body(s[3])) == 48:
                    found.add((o, s[3]))
                elif o and o.names[s[3]].startswith(TEXT):
                    stack.append((o, s[3]))
        one, = found
        return one

    def table(self, obj, section, va):
        body = obj.body(section)
        masked = bytearray(self.node.read(va, len(body)))
        slots, follow = [], []
        for offset, kind, index, addend in sorted(obj.relocations.get(section, [])):
            o, s = self.resolve(obj, index)
            to = self.node.relative.get(va + offset)
            if (kind, addend, s[4]) != (1, 0, 0) or to is None:
                raise ValueError("table slot " + hex(va + offset))
            masked[offset:offset + 8] = bytes(8)
            slots.append([offset, hex(to), s[0] or o.names[s[3]]])
            if o:
                follow.append((o, s[3], to))
        ours = [s[0] for s in slots]
        theirs = [p for p in range(0, len(body), 8) if va + p in self.node.relative]
        if ours != theirs or bytes(masked) != body:
            raise ValueError("table differs at " + hex(va))
        self.tables.append(dict(start=hex(va), size=len(body), slots=slots))
        self.table_bodies[va] = bytes(body)
        return follow

    def function(self, obj, section, va):
        body = obj.body(section)
        name, = [s[0] for s in obj.symbols if s[1] == 2 and s[3] == section]
        rows = sorted(obj.relocations.get(section, []))
        fields = [dict(offset=o, kind=k, addend=a) for o, k, _, a in rows]
        end = self.node.ends[va]
        record = dict(start=va, end=end, symbol=name, extent_equal=end == va + len(body),
                      source_length=len(body), relocations=fields, links=[])
        self.functions.append(record)
        if not record["extent_equal"]:
            return []
        target = self.node.read(va, len(body))
        record.update(source_body_sha256=digest(body), target_body_sha256=digest(target),
                      comparison=compare(body, target, fields), body=body)
        follow = []
        for offset, kind, index, addend in rows:
            o, s = self.resolve(obj, index)
            to = va + offset - addend + struct.unpack_from("<i", target, offset)[0]
            if kind in (9, 41, 42):
                to = self.node.relative.get(to, 0)
            record["links"].append([offset, hex(to), s[0] or o.names[s[3]]])
            if o and kind == 2 and o.names[s[3]].startswith(DATA) and va + offset - addend == va + offset + 4:
                follow.append((o, s[3], to))
        return follow

    def run(self):
        queue = [(*self.entry(), FIRST)]
        while queue:
            obj, section, va = queue.pop(0)
            known = self.done.setdefault((id(obj), section), va)
            if known != va:
                raise ValueError("one rebuilt section at two addresses " + hex(va))
            if va in [int(t["start"], 16) for t in self.tables] + [f["start"] for f in self.functions]:
                continue
            step = self.function if obj.names[section].startswith(TEXT) else self.table
            queue.extend(step(obj, section, va))


def write(directory):
    walk = Walk(directory)
    walk.run()
    blob = b""
    for f in walk.functions:
        if "body" in f:
            f["source_offset"] = len(blob)
            blob += f.pop("body")
    (HERE / "bodies.bin").write_bytes(blob)
    doc = dict(target_sha256=SHA, bodies_sha256=digest(blob), tables=walk.tables, records=walk.functions)
    (HERE / "comparison.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")


def verify():
    doc, node = json.loads((HERE / "comparison.json").read_text(encoding="utf-8")), Node()
    blob = (HERE / "bodies.bin").read_bytes()
    if digest(blob) != doc["bodies_sha256"]:
        raise ValueError("bodies.bin digest")
    for t in doc["tables"]:
        va = int(t["start"], 16)
        for offset, to, _ in t["slots"]:
            if node.relative.get(va + offset) != int(to, 16):
                raise ValueError("table slot changed")
        print("table", t["start"], t["size"], "B", len(t["slots"]), "pointer slots, other bytes equal")
    for f in doc["records"]:
        size = f["end"] - f["start"]
        if node.ends[f["start"]] != f["end"]:
            raise ValueError("extent " + hex(f["start"]))
        if not f["extent_equal"]:
            print("function", hex(f["start"]), size, "B, rebuilt", f["source_length"], "B, not compared", f["symbol"][:80])
            continue
        body = blob[f["source_offset"]:f["source_offset"] + size]
        result = compare(body, node.read(f["start"], size), f["relocations"])
        if result != f["comparison"] or digest(body) != f["source_body_sha256"]:
            raise ValueError("record differs " + hex(f["start"]))
        print("function", hex(f["start"]), size, "B raw_equal", result["raw_equal"], "outside relocations",
              result["relocation_qualified"], f["symbol"][:80])


SHARD = "research/byte-windows/storage-rocksdb-error-vtables.json"
REL = "research/work-items/RE-009-i3910-rocksdb-error-vtables"


def tables(directory):
    """Write the probe's table sections (pointer slots zero, as in the relocatable object) and their slots.

    Each slot records the R_X86_64_RELATIVE addend of #115 .rela.dyn at that address. The walk already
    required that addend to be the address it placed for the section the probe relocation names, so the
    addends are #115 values checked against the walk, not values produced by linking the probe.

    The 48-byte ErrorVTable is pointer slots only, which a data window cannot hold alone. The six sections
    are contiguous in #115, so tables.json also records them as one window in address order.
    """
    walk = Walk(directory)
    walk.run()
    doc = json.loads((HERE / "comparison.json").read_text(encoding="utf-8"))
    if [dict(t) for t in walk.tables] != doc["tables"]:
        raise ValueError("walk differs from comparison.json")
    blob, rows = b"", []
    for t in sorted(walk.tables, key=lambda t: int(t["start"], 16)):
        va = int(t["start"], 16)
        body, target = walk.table_bodies[va], walk.node.read(va, t["size"])
        relocations = [dict(offset=o, width=8, kind=8, addend=walk.node.relative[va + o]) for o, _, _ in t["slots"]]
        rows.append(dict(start=t["start"], size=t["size"], source_offset=len(blob),
                         source_body_sha256=digest(body), target_body_sha256=digest(target),
                         raw_equal=body == target, relocations=relocations))
        blob += body
    start = int(rows[0]["start"], 16)
    if any(int(r["start"], 16) - start != r["source_offset"] for r in rows):
        raise ValueError("tables are not contiguous in #115")
    window = dict(start=hex(start), size=len(blob), source_body_sha256=digest(blob),
                  target_body_sha256=digest(walk.node.read(start, len(blob))), raw_equal=blob == walk.node.read(start, len(blob)),
                  relocations=[dict(r, offset=r["offset"] + t["source_offset"]) for t in rows for r in t["relocations"]])
    (HERE / "tables.bin").write_bytes(blob)
    (HERE / "tables.json").write_text(json.dumps(dict(target_sha256=SHA, tables_sha256=digest(blob), tables=rows,
                                                       window=window), indent=1) + "\n", encoding="utf-8")
    for r in rows:
        print("table", r["start"], r["size"], "B raw_equal", r["raw_equal"], len(r["relocations"]), "RELATIVE slots")
    print("window", window["start"], window["size"], "B raw_equal", window["raw_equal"], len(window["relocations"]), "RELATIVE slots")


DATA_SHARD = "research/data-windows/storage-rocksdb-error-vtables.json"
ROLES = {"0x6408ba0": "anyhow ErrorVTable for rocksdb::Error",
         "0x6408ad0": "dyn Error vtable of rocksdb::Error",
         "0x6408b48": "dyn Error vtable of anyhow::ErrorImpl<rocksdb::Error>",
         "0x6408ab0": "dyn Display vtable of rocksdb::Error",
         "0x6408b28": "dyn Display vtable of anyhow::ErrorImpl<rocksdb::Error>",
         "0x6408a90": "&T as Debug vtable"}


def data():
    doc = json.loads((HERE / "tables.json").read_text(encoding="utf-8"))
    w, va = doc["window"], int(doc["window"]["start"], 16)
    roles = "; ".join(f"{t['start']} {ROLES[t['start']]}" for t in doc["tables"])
    windows = [dict(
        id=f"node115-rocksdb-error-vtables-{va:x}", target="node115", component="storage",
        dependency="vendored-crates",
        label=f"rocksdb::Error behind anyhow: six contiguous vtables reached by the ErrorVTable walk ({roles})",
        section=".data.rel.ro", address=va, size=w["size"], target_body_sha256=w["target_body_sha256"],
        source=dict(path=REL + "/tables.bin", encoding="binary", offset=0, length=w["size"],
                    body_sha256=w["source_body_sha256"]),
        source_kind="Rust 1.95.0 ThinLTO probe .data.rel.ro sections (rocksdb 0.21.0, anyhow 1.0.86); slot addends from #115 .rela.dyn, checked by the walk",
        boundary_basis="Six complete relocatable input sections reached from From<rocksdb::Error> for anyhow::Error, contiguous in #115",
        evidence=REL + "/tables.json",
        relocations=dict(path=REL + "/tables.json", pointer=["window", "relocations"]))]
    (ROOT / DATA_SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=windows), separators=(",", ":")) + "\n", encoding="utf-8")
    path = ROOT / "research/data-windows.json"
    reg = json.loads(path.read_text(encoding="utf-8"))
    if DATA_SHARD not in reg["shards"]:
        reg["shards"].append(DATA_SHARD)
    for name in ("tables.bin", "tables.json"):
        reg["evidence_sha256"][REL + "/" + name] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, indent=2) + "\n", encoding="utf-8")
    for x in windows:
        print("data window", hex(x["address"]), x["size"], "B", len(w["relocations"]), "RELATIVE slots", x["label"])


def owner(symbol):
    """All walked code is upstream: anyhow, or core::error defaults for rocksdb::Error and ErrorImpl."""
    return "vendored-crates" if "anyhow" in symbol or "rocksdb" in symbol else "rust-core"


def register():
    from byte_progress import load_registry
    doc = json.loads((HERE / "comparison.json").read_text(encoding="utf-8"))
    taken = sorted((w["start"], w["end"]) for w in load_registry(ROOT)["windows"]
                   if w["target"] == "node115" and not w["id"].startswith("node115-rocksdb-error-vt-"))
    def free(f):
        return all(e <= f["start"] or s >= f["end"] for s, e in taken)
    windows = []
    for i, f in enumerate(doc["records"]):
        if not f["extent_equal"] or not f["comparison"]["relocation_qualified"] or not free(f):
            continue
        size = f["end"] - f["start"]
        windows.append(dict(
            id=f"node115-rocksdb-error-vt-{f['start']:x}", component="storage", dependency=owner(f["symbol"]),
            label=f"rocksdb::Error anyhow table method {f['symbol'][:110]} ({f['start']:#x}), placed by its table slot",
            target="node115", start=f["start"], end=f["end"], target_body_sha256=f["target_body_sha256"],
            source=dict(path=REL + "/bodies.bin", encoding="binary", offset=f["source_offset"], length=size,
                        body_sha256=f["source_body_sha256"]),
            source_kind="Rust 1.95.0 ThinLTO probe: rocksdb 0.21.0 Error and anyhow 1.0.86 from vendored source, jemalloc symbols unresolved",
            boundary_basis="Complete .eh_frame FDE equal to the rebuilt symbol size; reached through the ErrorVTable walk",
            evidence=REL + "/comparison.json",
            relocations=dict(path=REL + "/comparison.json", pointer=["records", i, "relocations"])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=windows), separators=(",", ":")) + "\n", encoding="utf-8")
    path = ROOT / "research/byte-windows.json"
    reg = json.loads(path.read_text(encoding="utf-8"))
    if SHARD not in reg["shards"]:
        reg["shards"].append(SHARD)
    for name in ("bodies.bin", "comparison.json"):
        reg["evidence_sha256"][REL + "/" + name] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    for w in windows:
        print("registered", hex(w["start"]), w["end"] - w["start"], "B", w["dependency"], w["label"][:90])
    print("registered", len(windows), "windows", sum(w["end"] - w["start"] for w in windows), "B")


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build", type=Path)
    mode.add_argument("--objects", type=Path)
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--register", action="store_true")
    mode.add_argument("--tables", type=Path)
    mode.add_argument("--data", action="store_true")
    args = parser.parse_args()
    if args.build:
        return build(args.build.resolve())
    if args.objects:
        write(args.objects.resolve())
    if args.register:
        return register()
    if args.tables:
        return tables(args.tables.resolve())
    if args.data:
        return data()
    verify()


if __name__ == "__main__":
    main()
