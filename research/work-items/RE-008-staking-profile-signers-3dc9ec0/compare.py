"""RE-008 #3928. Rebuild the signer projection and follow actual set and Vec specializations."""
from pathlib import Path
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("reward", HERE.parent/"RE-008-staking-reward-rows-3dce3c0/census.py")
lib = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lib)
lib.DOWN[lib.DOWN.index("-Cllvm-args=-import-instr-limit=100")] = "-Cllvm-args=-import-instr-limit=50"
check, sha, fields = lib.check, lib.sha, lib.fields
SET, ROWS, STEP, SORT, BULK, RESTORE = 0x451d9a0, 0x3dc9ec0, 0x37c8560, 0x436ebb0, 0x3595c90, 0x3c374e0
ERR, ALLOC, FREE, RESERVE, RESUME = lib.ERR, lib.MALLOC, lib.FREE, lib.RESERVE, lib.RESUME
SLOTS = {ALLOC: 0x6355830, ERR: 0x141e264, FREE: 0x635de30, 0x64df490: 0x141e251, 0x64e9420: 0x36fe7d0}
lib.SLOTS.update(SLOTS)
lib.NAMES.update({ROWS: "SpecFromIter", STEP: "4next", BULK: "bulk_push",
                  SORT: "insertion_sort_shift_left", 0x64e9420: "driftsort_main"})
lib.PLAN.update({SET: [ROWS, ALLOC, BULK, FREE, SORT, 0x64df490, 0x64e9420, FREE, RESUME],
                 ROWS: [STEP, ERR, ALLOC, RESERVE, STEP, ERR, FREE, RESUME], SORT: [lib.CMP]})


def chain(up, down):
    fs, _ = lib.build(up, down)
    entry, = fs["restore"]
    # The entry also has references with positive addends to LazyLock control words.
    obj, tab, _, sec = entry
    rel = next(obj.get_section_by_name(".rela"+sec.name).iter_relocations())
    symbol = tab.get_symbol(rel["r_info_sym"]).name
    check(rel["r_offset"] == 241 and rel["r_info_type"] == 4 and rel["r_addend"] == -4 and
          sec.data()[240:245] == bytes.fromhex("e800000000") and "BTreeSet" in symbol, "restore edge")
    parent = lib.follow(fs, entry, dict(symbol=symbol))
    rows = lib.follow(fs, parent, fields(parent)[0])
    return fs, entry, parent, rows


def compare(node, frames, up, down):
    fs, entry, parent, rows = chain(up, down)
    def child(fn, pos):
        return lib.follow(fs, fn, fields(fn)[pos])
    step = child(rows, 0)
    check(step is child(rows, 4) and "btree..map..Iter" in step[2].name, "shared tree step")
    reserve = child(rows, 3)
    result = lib.compare(node, frames, ROWS, rows)
    result["source_offset"] = 0
    peers = [lib.compare(node, frames, va, fn) for va, fn in
             [(SET, parent), (RESERVE, reserve), (SORT, child(parent, 4))]]
    gaps = {hex(va): lib.tools["gaps"](node, frames, va, fn) for va, fn in
            [(STEP, step), (0x43bd550, child(reserve, 1)), (BULK, child(parent, 2))]}
    frame = frames[RESTORE]
    gaps[hex(RESTORE)] = dict(frame=frame, raw=entry[3].data().hex(),
                              target=node.read(RESTORE, frame["end"]-RESTORE).hex(), first_field=241)
    return result, peers, gaps


def bounds(up, down):
    with tempfile.TemporaryDirectory(dir="work") as temp:
        source = up + down[down.index("use std::collections::BTreeSet;"):] + (HERE/"bounds.rs").read_text(encoding="utf-8")
        (Path(temp)/"cases.rs").write_text(source, encoding="utf-8")
        subprocess.run(lib.RUST+["cases.rs"], cwd=temp, check=True)
        return subprocess.check_output(["./cases"], text=True, cwd=temp).strip()


def main():
    node = lib.Node()
    frames = {r["start"]: r for r in lib.frames_of(node.data)[1]}
    for slot, dest in SLOTS.items():
        check(node.relative(slot) == dest, "GOT")
    check(node.read(RESUME, 6) == b"\xff\x25"+struct.pack("<i", 0x64ee178-RESUME-6), "PLT")
    elf = lib.ELFFile(lib.io.BytesIO(node.data))
    for table, addr, typ, name in [(".rela.dyn", lib.CMP, 6, "memcmp"),
                                   (".rela.plt", 0x64ee178, 7, "_Unwind_Resume")]:
        r, = [x for x in elf.get_section_by_name(table).iter_relocations() if x["r_offset"] == addr]
        check(r["r_info_type"] == typ and
              elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == name, "import")
    edges = []
    for site, dest in [(0x3c375d0, SET), (0x24b7832, SET), (0x451d9ea, ROWS),
                       (0x3dc9f23, STEP), (0x3dca103, STEP), (0x3c3765f, 0x3d6eee0)]:
        data = node.read(site, 5)
        check(data == b"\xe8"+struct.pack("<i", dest-site-5), "call")
        edges.append([hex(site), hex(dest), data.hex()])
    up, down = [(HERE/f).read_text(encoding="utf-8") for f in ("bridge.rs", "probe.rs")]
    tests = bounds(up, down)
    print(tests, flush=True)
    check(tests == "120 profile and restore cases", "tests")
    row, peers, gaps = compare(node, frames, up, down)
    for record in [row]+peers:
        print(hex(record["start"]), record["raw_equal"], "raw", len(record["raw"])//2,
              "placed", len(record["relocations"]), "fields", len(record["unwind"]["lsda"])//2, "LSDA")
    for va, gap in gaps.items():
        print(va, "open", len(gap["raw"])//2, "vs", len(gap["target"])//2)
    check((row, peers, gaps) == compare(node, frames, up, down), "two builds")
    raw = bytes.fromhex(row["raw"])
    mask = {i for r in row["relocations"] for i in range(r["offset"], r["offset"]+4)}
    def same(body):
        return len(body) == len(raw) and all(x == y or i in mask for i, (x, y) in enumerate(zip(raw, body)))
    hits = [hex(a) for a, f in frames.items() if f["end"]-a == len(raw) and same(node.read(a, len(raw)))]
    check(hits == [hex(ROWS)] and not same(node.read(ROWS+1, len(raw))), "boundary")
    print("Equal outside fields", hits)
    variant = down.replace("prefix: [u8; 60]", "prefix: [u8; 56]").replace("tail: u64", "pad: u32, tail: u64")
    wrong = chain(up, variant)[3]
    other = wrong[3].data()
    check(not same(other), "shifted signer")
    diffs = [hex(i) for i, (x, y) in enumerate(zip(other, raw)) if x != y and i not in mask]
    check(len(other) == 881 and [r["offset"] for r in fields(wrong)] == [r["offset"] for r in row["relocations"]]
          and diffs == ["0x7c", "0x87", "0x25c", "0x267"], "offset control")
    print("Signer at +56", len(other), "bytes, non-field differences", len(diffs), diffs[:12])
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(lib.NODE, compiler)
    doc = dict(target_sha256=lib.NODE, compiler=compiler, bridge=lib.UP, downstream=lib.DOWN,
               sources=[sha(s.encode()) for s in (up, down)], records=[row], edges=edges,
               peers=peers, slots=SLOTS, gaps=gaps, tests=tests, masked_hits=hits,
               shifted_signer=dict(raw=other.hex(), relocations=fields(wrong), differences=diffs))
    for name, data in (("bodies.bin", raw), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if sys.argv[1:] == ["--write"]:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    print("Two builds agree. Extent, byte and destination controls passed.")


if __name__ == "__main__":
    main()
