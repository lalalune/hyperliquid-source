"""RE-008 #3928. Follow validators through the set constructor into both iterators."""
from pathlib import Path
import json
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-008-staking-profile-signers-3dc9ec0")
support = runpy.run_path(str(BASE/"compare.py"))
lib = support["lib"]
fields, check, sha = lib.fields, lib.check, lib.sha
ROOT, SET, ROWS, EXTRA, PROFILE = 0x3c3a290, 0x451d300, 0x3dd08a0, 0x37c5980, 0x37c8560
BULK, SORT, DRIFT = 0x3547170, 0x436ebb0, 0x64e4e08
ALLOC, FREE, COPY, ERR, RESUME, GROW = lib.MALLOC, lib.FREE, lib.COPY, lib.ERR, lib.RESUME, lib.RESERVE
slots = {k: v for k, v in support["SLOTS"].items() if k != 0x64e9420}
slots[DRIFT] = 0x36e2eb0
lib.SLOTS.update(slots)
lib.NAMES.update({SET: "BTreeSet", ROWS: "SpecFromIter", EXTRA: "4next", PROFILE: "4next",
                  BULK: "bulk_push", DRIFT: "driftsort_main"})
lib.PLAN.update({
    ROOT: [SET],
    SET: [COPY, ROWS, ALLOC, BULK, FREE, SORT, 0x64df490, DRIFT, FREE, RESUME],
    ROWS: [EXTRA, PROFILE, ERR, ALLOC, COPY, GROW, EXTRA, PROFILE, ERR, FREE, RESUME],
})


def chain(up, down):
    fs, _ = lib.build(up, down)
    def child(fn, index):
        return lib.follow(fs, fn, fields(fn)[index])
    entry, = fs["validators"]
    parent = child(entry, 0)
    rows = child(parent, 1)
    return entry, parent, rows, child


def compare(node, frames, up, down):
    entry, parent, rows, child = chain(up, down)
    a, b = child(rows, 0), child(rows, 1)
    check(a is child(rows, 6) and b is child(rows, 7) and a is not b, "iterator pairs")
    check("btree" in a[2].name and "btree" in b[2].name, "tree symbols")
    grow = child(rows, 5)
    records = [lib.compare(node, frames, va, fn) for va, fn in [(SET, parent), (ROWS, rows)]]
    peers = [lib.compare(node, frames, va, fn) for va, fn in
             [(ROOT, entry), (SORT, child(parent, 5)), (GROW, grow)]]
    gaps = {hex(va): lib.tools["gaps"](node, frames, va, fn) for va, fn in [
        (EXTRA, a), (PROFILE, b), (BULK, child(parent, 3)), (0x43bd550, child(grow, 1))]}
    offset = 0
    for row in records:
        row["source_offset"] = offset
        raw = bytes.fromhex(row["raw"])
        offset += len(raw)
        mask = {i for r in row["relocations"] for i in range(r["offset"], r["offset"]+4)}
        def same(body):
            return all(x == y or i in mask for i, (x, y) in enumerate(zip(body, raw, strict=True)))
        row["masked_hits"] = [hex(va) for va, frame in frames.items()
                              if frame["end"]-va == len(raw) and same(node.read(va, len(raw)))]
        check(hex(row["start"]) in row["masked_hits"] and
              not same(node.read(row["start"]+1, len(raw))), "extent")
    swapped = lib.PLAN[ROWS].copy()
    swapped[:2] = swapped[1::-1]
    check(lib.place(raw, ROWS, len(raw), fields(rows), swapped) != node.read(ROWS, len(raw)), "swapped steps")
    return records, peers, gaps


def main():
    node = lib.Node()
    frames = {r["start"]: r for r in lib.frames_of(node.data)[1]}
    for slot, dest in slots.items():
        check(node.relative(slot) == dest, "relative slot")
    check(node.read(RESUME, 6) == b"\xff\x25"+struct.pack("<i", 0x64ee178-RESUME-6), "PLT")
    elf = lib.ELFFile(lib.io.BytesIO(node.data))
    for table, addr, typ, name in [(".rela.dyn", lib.CMP, 6, "memcmp"),
                                   (".rela.dyn", COPY, 6, "memcpy"),
                                   (".rela.plt", 0x64ee178, 7, "_Unwind_Resume")]:
        r, = [x for x in elf.get_section_by_name(table).iter_relocations() if x["r_offset"] == addr]
        check(r["r_info_type"] == typ and
              elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == name, "import")
    up, down = (BASE/"bridge.rs").read_text(encoding="utf-8"), (HERE/"probe.rs").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        source = up + down[down.index("use std::collections::BTreeSet;"):] + (HERE/"bounds.rs").read_text(encoding="utf-8")
        (Path(tmp)/"cases.rs").write_text(source, encoding="utf-8")
        subprocess.run(lib.RUST+["cases.rs"], cwd=tmp, check=True)
        tests = subprocess.check_output(["./cases"], cwd=tmp, text=True).strip()
    print(tests)
    check(tests == "180 union cases", "count")
    records, peers, gaps = compare(node, frames, up, down)
    for r in records+peers:
        print(hex(r["start"]), r["raw_equal"], "raw", len(r["raw"])//2, "placed", len(r["relocations"]),
              "fields", len(r["unwind"]["lsda"])//2, "LSDA", r["unwind"]["extra_nops"], "CFI nops",
              r.get("masked_hits", "peer"))
    for va, gap in gaps.items():
        print(va, "open", len(gap["raw"])//2, "vs", len(gap["target"])//2)
    check((records, peers, gaps) == compare(node, frames, up, down), "two builds")
    other = down[:down.index("    s.extra")] + """
    s.extra.iter().chain(s.profiles.iter().map(|(k,_)| k)).copied().collect()
""" + down[down.index("}", down.index("    s.extra")):]
    entry, parent, rows, _ = chain(up, other)
    check(entry[3].data().hex() == peers[0]["raw"] and parent[3].data().hex() == records[0]["raw"],
          "control callers")
    check(len(rows[3].data()) == 1191, "copy after chain")
    control = dict(raw=rows[3].data().hex(), relocations=fields(rows))
    print("Copy after chain, identical unplaced callers, Vec", len(rows[3].data()))
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(lib.NODE, compiler)
    doc = dict(target_sha256=lib.NODE, compiler=compiler, bridge=lib.UP, downstream=lib.DOWN,
               sources=[sha(s.encode()) for s in (up, down)], records=records, peers=peers, slots=slots,
               gaps=gaps, tests=tests, copy_after_chain=control)
    bodies = b"".join(bytes.fromhex(r["raw"]) for r in records)
    for name, data in (("bodies.bin", bodies), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if sys.argv[1:] == ["--write"]:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    print("Two builds agree. Extent, byte, step and destination controls passed.")


if __name__ == "__main__":
    main()
