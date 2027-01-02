"""RE-001 #3906. Compare two rust-alloc functions and rust-core cleanup reached by the 80-byte map collector."""
import json
from pathlib import Path
import runpy
import struct
import sys

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
base = P.parent / "RE-001-node115-twap-tree-23b1160"
twap = runpy.run_path(str(base/"bulk.py"))
m = twap["m"]
h, last, bp, u = (m[k] for k in ("h", "last", "bp", "u"))
SLOTS = {**twap["SLOTS"], 0x64df4c0: ("panic_in_cleanup", 0x1680cab),
         0x64e5878: ("driftsort_main", 0x4f39c10)}
TREE, BULK = 0x23b5a10, 0x1cde9f0
DROP = 0x1c58ed0
CALLS = {DROP: (BULK, 0x1cdf6c7), TREE: (0x2daff70, 0x2daffda), BULK: (TREE, 0x23b5ae5)}
ROLES = {0x22c9290: "9from_iter", BULK: "9bulk_push", 0x2315b70: "drop_in_place$LT$$u5b$",
         0x26cf880: "insertion_sort", 0x2429a00: "drop_in_place$LT$alloc..vec..Vec",
         0x2474870: "BTreeMap", 0x282b7e0: "into_iter..IntoIter",
         0x1c5e2e0: "drop_in_place$LT$rows..Value", 0x1c58ed0: "drop_in_place",
         0x63f0a50: "_Unwind_Resume"}
DEST = {
    DROP: [0x282b7e0, 0x1c5e2e0, 0x1c5e2e0, 0x63f0a50, 0x64df4c0],
    TREE: [0x22c9290, 0x64df480, BULK, 0x2315b70, 0x64df4a0, 0x26cf880, 0x64df490,
           0x64e5878, 0x2429a00, 0x64df4c0, 0x64df4a0, 0x63f0a50, 0x2429a00, 0x63f0a50, 0x64df4c0],
    BULK: [0x64df4a0, 0x2474870, 0x64df4a0, 0x64df4a0, 0x64df480, 0x64df480, 0x64df480,
           0x282b7e0, 0x64df568, 0x64df568, 0x64df508, 0x64df508, 0x64df568, 0x64df508,
           0x5cd6a8, 0x641fa70, 0x64df730, 0x64df490, 0x5cd888, 0x641fbd8, 0x64df730,
           0x64df490, 0x4585c0, 0x641fae8, 0x64df730, 0x64df490, 0x641fb00, 0x64df830,
           0x64df4a0, 0x2474870, 0x64df4a0, 0x64df4c0, 0x64df4a0, 0x1c5e2e0, 0x64df4c0,
           0x1c5e2e0, 0x1c58ed0, 0x63f0a50, 0x64df4c0],
}
SRC, EV = str(P/"bodies.bin"), str(P/"comparison.json")


def inspect(directory, image, node, va):
    mode, other, role, length = (("slice", "boxed", "9from_iter", 462) if va == TREE
                                 else ("boxed", "slice", "9bulk_push", 3308))
    if va == DROP:
        mode, other, role, length = "boxed", "control", "DedupSortedIter", 91
    items = last.functions(directory/mode)
    if va == DROP:
        # Both instantiations have identical unlinked text. Follow the specific call.
        (bulk, bulk_obj), = [(g, o) for name, group in items.items() if "9bulk_push" in name
                 for g, o in group if len(g.body) == 3308]
        ref, = [x for r, x in zip(bulk.relocations, bulk.fields, strict=True)
                 if r["offset"] == 3288]
        role = ref["symbol"]
        if not role:
            role, = [g.name for group in items.values() for g, o in group
                     if o is bulk_obj and g.index == ref["section"]]
        if not ("DedupSortedIter" in role):
            raise AssertionError()
    (f, obj), = [pair for name, group in items.items()
                 if role in name and ("BTreeMap" in name or va != TREE)
                 for pair in group if len(pair[0].body) == length]
    frame = image.frame(va)
    actual = image.body(va, frame["range"])
    if not (len(actual) == length and u.differences(obj.frame(f.index, 0), frame) == []):
        raise AssertionError()
    caller, site = CALLS[va]
    parent = image.body(caller, image.frame(caller)["range"])
    ins = list(m["capstone"].Cs(3, 8).disasm(parent, caller))
    if not ([i.address for i in ins if i.mnemonic == "call" and i.op_str == hex(va)] == [site]):
        raise AssertionError()
    fields, helpers, data = [], {}, []
    for r, x, dest in zip(f.relocations, f.fields, DEST[va], strict=True):
        name = x["symbol"]
        if not (r["addend"] == -4 and x["value"] == 0):
            raise AssertionError()
        if dest in SLOTS:
            symbol, value = SLOTS[dest]
            if not (symbol in name and r["kind"] == 9 and node.pointers[dest] == value):
                raise AssertionError()
        elif dest in ROLES:
            if not (r["kind"] == 4):
                raise AssertionError()
            if not name:
                name, = [g.name for group in items.values() for g, o in group
                         if o is obj and g.index == x["section"]]
            if not (ROLES[dest] in name):
                raise AssertionError((hex(dest), name))
            value = dest
        else:
            if not (r["kind"] == 2):
                raise AssertionError()
            idx = x["section"]
            name = obj.section_name(idx)
            raw = obj.section(idx)
            if not (raw and raw == node.read(dest, len(raw))):
                raise AssertionError()
            item = dict(start=dest, body=raw.hex())
            if dest in (0x641fa70, 0x641fbd8, 0x641fae8, 0x641fb00):
                if not (len(raw) == 24 and node.pointers[dest] == 0x4344f8):
                    raise AssertionError()
                size, line, col = struct.unpack_from("<QII", raw, 8)
                rel = obj.relocations(idx)
                if not (list(rel) == [0]):
                    raise AssertionError()
                kind, sym, add = rel[0]
                _, _, section, off, _ = obj.syms[sym]
                if not ((kind, add, off, size) == (1, 0, 0, 91)):
                    raise AssertionError()
                path = obj.section(section)
                if not (path == node.read(0x4344f8, size+1) and path.endswith(b"btree/node.rs\0")):
                    raise AssertionError()
                item.update(path=path[:-1].decode(), pointer=0x4344f8, line=line, column=col)
            else:
                if not (not obj.relocations(idx) and raw.startswith(b"assertion failed: ")):
                    raise AssertionError()
            data.append(item)
            value = dest
        fields.append(dict(r, symbol=name, destination=dest, resolved=value))
        if name in items and value not in helpers:
            g, owner = items[name][0]
            tf = image.frame(value)
            target = image.body(value, tf["range"])
            item = dict(symbol=name, target_length=len(target), target_sha256=h.sha(target),
                        source_length=len(g.body), source_sha256=h.sha(g.body))
            if len(g.body) == len(target):
                item.update(comparison=bp.compare(g.body, target, g.relocations),
                            unwind=u.cause(owner.frame(g.index, 0), tf))
            helpers[value] = item

    def accepts(code):
        return (len(code) == len(f.body) and bp.compare(f.body, code, fields)["relocation_qualified"]
                and all(va+x["offset"]+4+struct.unpack_from("<i", code, x["offset"])[0]
                        == x["destination"] for x in fields))

    if not (accepts(actual) and not accepts(actual[:-1]) and not accepts(actual+b"\0")):
        raise AssertionError()
    for delta in (-1, 1):
        if not (not accepts(image.body(va+delta, length))):
            raise AssertionError()
    for i in range(length):
        bad = bytearray(actual)
        bad[i] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    same = [a for a, row in image.fdes.items() if row["end"]-a == length]
    hits = [a for a in same if bp.compare(f.body, image.body(a, length), fields)["relocation_qualified"]]
    if not (hits == [va]):
        raise AssertionError(hits)
    controls = []
    for name, group in last.functions(directory/other).items():
        if va == DROP:
            if "DedupSortedIter" not in name or "drop_in_place" not in name:
                continue
        elif role not in name or (va == TREE and "BTreeMap" not in name):
            continue
        for g, _ in group:
            if not (len(g.body) != length):
                raise AssertionError()
            controls.append(dict(symbol=name, length=len(g.body), sha256=h.sha(g.body)))
    if not (controls):
        raise AssertionError()
    return f.body, dict(start=va, end=va+length, mode=mode, symbol=f.name,
                        caller=dict(start=caller, sha256=h.sha(parent), site=site),
                        target_hex=actual.hex(), target_body_sha256=h.sha(actual),
                        source_body_sha256=h.sha(f.body), comparison=bp.compare(f.body, actual, fields),
                        relocations=fields, helpers={hex(k): v for k, v in helpers.items()},
                        data=data, fde=frame["fde"], cie=frame["cie"].hex(), cfa=frame["cfa"].hex(),
                        lsda=frame["lsda"].hex(), lsda_va=frame["lsda_va"], same_size=len(same),
                        controls=controls)


def register(records):
    windows = []
    existing = m["load"]()["windows"]
    for i, r in enumerate(records):
        a, b = r["start"], r["end"]
        if a == DROP:
            prior, = [w for w in existing if w["target"] == "node115" and w["start"] == DROP]
            if not (prior["end"] == b):
                raise AssertionError()
            if not (prior["source"]["body_sha256"] == r["source_body_sha256"]):
                raise AssertionError()
            if not (prior["target_body_sha256"] == r["target_body_sha256"]):
                raise AssertionError()
            continue
        key = f"node115-snapshot-tree-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < b and w["end"] > a:
                if not (w["id"] == key):
                    raise AssertionError()
        role = {TREE: "FromIterator", BULK: "bulk_push", DROP: "DedupSortedIter drop"}[a]
        windows.append(dict(id=key, target="node115", component="foundation", dependency="rust-alloc",
                            start=a, end=b, evidence=EV, source_kind="Rust 1.95.0 ThinLTO BTreeMap",
                            label=f"BTreeMap {role} for 80-byte address rows ({hex(a)})",
                            boundary_basis="Complete FDE, STT_FUNC, parent call and exception table",
                            source=dict(path=SRC, encoding="binary", offset=r["source_offset"],
                                        length=b-a, body_sha256=r["source_body_sha256"]),
                            target_body_sha256=r["target_body_sha256"],
                            relocations=dict(path=EV, pointer=["records", i, "relocations"])))
    m["upsert_windows"](windows, shard="research/byte-windows/dep-rust-alloc-02.json",
                        evidence={p: h.sha(Path(p).read_bytes()) for p in (SRC, EV)})


if __name__ == "__main__":
    if not (__debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    if not (Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()):
        raise AssertionError()
    node = h.Node()
    image = u.Image(node.data, u.TARGET_NAMES)
    records, bodies = [], b""
    print("Linux x86-64 #115", h.SHA256, len(image.fdes), "FDEs")
    for va in (TREE, BULK, DROP):
        body, doc = inspect(Path(sys.argv[1]), image, node, va)
        if not ((body, doc) == inspect(Path(sys.argv[2]), image, node, va)):
            raise AssertionError()
        doc["source_offset"] = len(bodies)
        records.append(doc)
        bodies += body
        c = doc["comparison"]
        print(hex(va), doc["mode"], len(body), c["raw_equal_bytes"], c["equal_non_relocation_bytes"],
              len(doc["relocations"]), len(doc["lsda"])//2, "sole match of", doc["same_size"])
        print("other profile", [x["length"] for x in doc["controls"]])
        for k, v in doc["helpers"].items():
            print(k, v["source_length"], v["target_length"],
                  v.get("comparison", {}).get("relocation_qualified"), v.get("unwind"))
    edge, = [x for x in records[1]["relocations"] if x["destination"] == DROP]
    if not (edge["symbol"] == records[2]["symbol"]):
        raise AssertionError()
    if not (records[1]["helpers"][hex(DROP)]["source_sha256"] == records[2]["source_body_sha256"]):
        raise AssertionError()
    doc = dict(target_sha256=h.SHA256, records=records)
    for name, data in [(SRC, bodies), (EV, (json.dumps(doc, indent=1)+"\n").encode())]:
        if "--write" in sys.argv:
            Path(name).write_bytes(data)
        if not (Path(name).read_bytes() == data):
            raise AssertionError()
        print(name, h.sha(data))
    print("Both builds agree. Shift, extent, profile and per-byte controls passed.")
    if "--register" in sys.argv:
        register(records)
