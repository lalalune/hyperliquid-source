"""RE-001 #3914: compare the jump tables of l1-shared code windows with the tables in the compiled objects of their packets.

For every consumer in CONSUMERS the object built by that packet recipe (build.sh) holds the function symbol and its
jump tables as complete .rodata input sections whose cells are R_X86_64_PC32 relocations against the function. The
case offset of a cell is its addend minus the cell offset (relative to the function start). The #115 table is the one
the same lea of the consumer addresses; its cells are read as offsets from the table. A table pairs when the cell
count, every case offset and the lea offset are equal. The cells this gives at the #115 VAs are written to placed.bin.

  python3 jt.py OBJDIR             compare and check records.json against the recomputation
  python3 jt.py OBJDIR --write     rewrite records.json, placed.bin and the data-window shard
  python3 jt.py OBJDIR --only A,B  rebuild-compare only consumers A,B; the others keep their recorded rows
  python3 jt.py                    no objects: recompute placed.bin from the recorded case offsets and check it
                                   against the #115 bytes, records.json and the shard (what the test runs)
The capture is read as data and never run; the objects are read as data too.
"""
import argparse, hashlib, io, json, struct, sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/data-windows/fp-l1-shared-jump-tables.json"
sys.path.insert(0, str(ROOT / "tools"))
CONSUMERS = json.loads((HERE / "consumers.json").read_text())


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Node:
    def __init__(self):
        self.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        if sha(self.data) != SHA:
            raise ValueError("target digest")
        elf = ELFFile(io.BytesIO(self.data))
        self.segments = [(s["p_vaddr"], s["p_offset"], s["p_filesz"]) for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]

    def read(self, va, n):
        for v, o, z in self.segments:
            if v <= va and va + n <= v + z:
                return self.data[o + va - v:o + va - v + n]
        raise ValueError("unmapped %#x" % va)


def object_tables(path, size, name_part):
    """(symbol, body, [(lea offset, [case offsets])]) for the unique function symbol of this size in the object."""
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    symtab = elf.get_section_by_name(".symtab")
    syms = list(symtab.iter_symbols())
    hits = [s for s in syms if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] == size and name_part in s.name]
    if len(hits) != 1:
        return None
    fn = hits[0]
    text_index = fn["st_shndx"]
    text = elf.get_section(text_index)
    body = text.data()[fn["st_value"]:fn["st_value"] + size]
    relas = [s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"]
    leas, fields = {}, []
    for r in relas:
        if r["sh_info"] != text_index:
            continue
        for x in r.iter_relocations():
            off = x["r_offset"] - fn["st_value"]
            if not 0 <= off < size:
                continue
            fields.append(off)
            s = syms[x["r_info_sym"]]
            if x["r_info_type"] == 2 and s["st_info"]["type"] == "STT_SECTION":
                leas.setdefault(s["st_shndx"], []).append((off, x["r_addend"]))
    tables = []
    for r in relas:
        target = elf.get_section(r["sh_info"])
        if not target.name.startswith(".rodata") or r["sh_info"] not in leas:
            continue
        cells = sorted(r.iter_relocations(), key=lambda x: x["r_offset"])
        if not cells or any(x["r_info_type"] != 2 for x in cells):
            continue
        if [x["r_offset"] for x in cells] != list(range(0, 4 * len(cells), 4)) or target["sh_size"] != 4 * len(cells):
            continue
        if any(syms[x["r_info_sym"]]["st_shndx"] != text_index for x in cells):
            continue
        arms = [syms[x["r_info_sym"]]["st_value"] + x["r_addend"] - x["r_offset"] - fn["st_value"] for x in cells]
        refs = sorted((off - 3, addend + 4) for off, addend in leas[r["sh_info"]])
        starts = [off for off, at in refs if at == 0]
        if len(starts) == 1:  # one complete input section; other leas address a later cell of it
            tables.append((starts[0], arms, [(off, at) for off, at in refs if at]))
    return fn.name, body, sorted(fields), sorted(tables)


def find_object(objdir, c):
    found = []
    for path in sorted((objdir / c["objdir"]).rglob("*.o")):
        try:
            got = object_tables(path, c["size"], c["symbol"])
        except Exception:
            continue
        if got:
            found.append((path, got))
    if len(found) != 1:
        raise ValueError("%s: %d objects hold a %d-byte %s" % (c["start"], len(found), c["size"], c["symbol"]))
    return found[0]


def compare(objdir, only=None):
    """With only (a set of consumer starts), consumers outside it keep their recorded rows (checked against #115)."""
    node = Node()
    rows, blob = [], b""
    recorded = json.loads((HERE / "records.json").read_text())["tables"] if only is not None else []
    for c in CONSUMERS:
        start = int(c["start"], 16)
        if only is not None and c["start"] not in only:
            kept = [dict(r) for r in recorded if r["consumer"] == c["start"]]
            if not kept:
                raise ValueError("%s: no recorded rows to keep" % c["start"])
            for r in kept:
                table = int(r["table"], 16)
                placed = struct.pack("<%di" % r["cells"], *[start + a - table for a in r["case_offsets"]])
                if placed != node.read(table, 4 * r["cells"]):
                    raise ValueError("recorded table %s differs from #115" % r["table"])
                r["source_offset"] = len(blob)
                rows.append(r)
                blob += placed
            continue
        path, (name, body, fields, tables) = find_object(objdir, c)
        target = node.read(start, c["size"])
        mask = set()
        for f in fields:
            mask |= set(range(f, f + 4))
        outside = sum(a != b for i, (a, b) in enumerate(zip(body, target)) if i not in mask)
        for lea, arms, inner in tables:
            ins = target[lea:lea + 7]
            if ins[:3] not in (bytes.fromhex("488d05"), bytes.fromhex("488d0d"), bytes.fromhex("488d15"), bytes.fromhex("488d1d"),
                               bytes.fromhex("488d35"), bytes.fromhex("488d3d"), bytes.fromhex("4c8d05"), bytes.fromhex("4c8d0d"),
                               bytes.fromhex("4c8d15"), bytes.fromhex("4c8d1d"), bytes.fromhex("4c8d25"), bytes.fromhex("4c8d2d"),
                               bytes.fromhex("4c8d35"), bytes.fromhex("4c8d3d")):
                raise ValueError("%s+%d is not a rip-relative lea" % (c["start"], lea))
            table = start + lea + 7 + struct.unpack("<i", ins[3:7])[0]
            raw = node.read(table, 4 * len(arms))
            inner_ok = all(start + off + 7 + struct.unpack("<i", target[off + 3:off + 7])[0] == table + at for off, at in inner)
            node_arms = [table + v - start for v in struct.unpack("<%di" % len(arms), raw)]
            placed = struct.pack("<%di" % len(arms), *[start + a - table for a in arms])
            rows.append(dict(consumer=c["start"], window=c["window"], packet=c["packet"], symbol=name,
                             object=path.name, consumer_size=c["size"], consumer_bytes_differing_outside_relocations=outside,
                             lea_offset=lea, table=hex(table), inner_leas=[dict(lea_offset=o, cell_byte=at) for o, at in inner], cells=len(arms), case_offsets=arms,
                             equal=node_arms == arms and placed == raw and inner_ok, target_sha256=sha(raw),
                             source_offset=len(blob), source_sha256=sha(placed),
                             **({"dependency": c["dependency"]} if "dependency" in c else {})))
            blob += placed
    return rows, blob


def shard(rows):
    out = []
    for i, r in enumerate(rows):
        if not r["equal"]:
            continue
        out.append(dict(id="node115-l1-shared-jump-table-%s" % r["table"][2:], target="node115", component="l1-shared",
                        label="jump table of %s (%s, %d cases)" % (r["consumer"], r["window"], r["cells"]),
                        section=".rodata", address=int(r["table"], 16), size=4 * r["cells"], target_body_sha256=r["target_sha256"],
                        source=dict(path=REL + "/placed.bin", encoding="binary", offset=r["source_offset"], length=4 * r["cells"],
                                    body_sha256=r["source_sha256"]),
                        source_kind="rustc 1.95.0 object jump table (PC32 cells against the consumer), placed at #115 VAs",
                        boundary_basis="Complete relocatable .rodata input section of the compiled consumer",
                        evidence=REL + "/records.json", relocations=None,
                        **({"dependency": r["dependency"]} if "dependency" in r else {})))
    return dict(schema_version=1, windows=[], data_windows=out)


def check_recorded():
    node = Node()
    rows = json.loads((HERE / "records.json").read_text())["tables"]
    blob = (HERE / "placed.bin").read_bytes()
    for r in rows:
        start, table = int(r["consumer"], 16), int(r["table"], 16)
        placed = struct.pack("<%di" % r["cells"], *[start + a - table for a in r["case_offsets"]])
        raw = node.read(table, 4 * r["cells"])
        at = r["source_offset"]
        ok = placed == raw == blob[at:at + len(placed)] and sha(raw) == r["target_sha256"] == r["source_sha256"]
        print(r["table"], "cells", r["cells"], "placed from case offsets equals #115", ok)
        if not ok:
            raise SystemExit("table %s differs" % r["table"])
    if (ROOT / SHARD).read_text() != json.dumps(shard(rows), indent=1) + "\n":
        raise SystemExit("shard differs from records.json")
    print("tables", len(rows), "bytes", len(blob))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("objdir", type=Path, nargs="?")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--only", help="comma-separated consumer starts to rebuild; the others keep their recorded rows")
    args = parser.parse_args()
    if args.objdir is None:
        return check_recorded()
    only = set(args.only.split(",")) if args.only else None
    rows, blob = compare(args.objdir.resolve(), only)
    records = json.dumps(dict(target_sha256=SHA, issue=3914, tables=rows), indent=1) + "\n"
    doc = json.dumps(shard(rows), indent=1) + "\n"
    if args.write:
        (HERE / "records.json").write_text(records)
        (HERE / "placed.bin").write_bytes(blob)
        (ROOT / SHARD).write_text(doc)
        path = ROOT / "research/data-windows.json"
        reg = json.loads(path.read_text())
        if SHARD not in reg["shards"]:
            reg["shards"].append(SHARD)
        for name in ("records.json", "placed.bin"):
            reg["evidence_sha256"][REL + "/" + name] = sha((HERE / name).read_bytes())
        path.write_text(json.dumps(reg, indent=2) + "\n")
    for r in rows:
        print(r["consumer"], r["symbol"][:60], "lea", r["lea_offset"], "table", r["table"], "cells", r["cells"],
              "equal", r["equal"], "consumer non-reloc diffs", r["consumer_bytes_differing_outside_relocations"])
    print("tables", len(rows), "equal", sum(r["equal"] for r in rows), "bytes", sum(4 * r["cells"] for r in rows if r["equal"]))
    if (HERE / "records.json").read_text() != records or (HERE / "placed.bin").read_bytes() != blob:
        raise SystemExit("records.json or placed.bin differs from the recomputation")
    if (ROOT / SHARD).read_text() != doc:
        raise SystemExit("shard differs from the recomputation")


if __name__ == "__main__":
    main()
