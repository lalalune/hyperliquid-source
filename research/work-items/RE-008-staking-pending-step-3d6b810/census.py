"""RE-008 #3928. Compare the withdrawal iterator, its pending updates and its direct collector."""
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = Path("src/node115-base/src/l1_map.rs")
spec = importlib.util.spec_from_file_location("reward", "research/work-items/RE-008-staking-reward-rows-3dce3c0/census.py")
lib = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lib)
check, fields, sha = lib.check, lib.fields, lib.sha
WINDOW_PREFIX = "node115-staking-pending-step-3d6b810"
STEP, PARENT, DROP = 0x3d6b810, 0x3d70460, 0x3d904b0
TREE, ENTRY, DEFAULT, REMOVE = 0x390ae50, 0x3cd4de0, 0x3f153c0, 0x3ce7f00
REPORT, PANIC = 0x64e4ea8, 0x64df4c0
FREE, RESUME = lib.FREE, lib.RESUME
lib.STEP = STEP
lib.tools["FLAGS"][8] = "-Cllvm-args=-import-instr-limit=100"
lib.NAMES.update({STEP: "4next", TREE: "dying_next", ENTRY: "5entry", DEFAULT: "or_default",
                  REMOVE: "6remove", REPORT: "borrow"})
lib.SLOTS[PANIC] = 0x1680cab
lib.PLAN[STEP] = [FREE, TREE, ENTRY, DEFAULT, lib.UNDER, REPORT, REMOVE, FREE, FREE, TREE, FREE, FREE]


def build_delta(records, bodies_sha, census_sha):
    row, = records
    check(row["start"] == STEP and row["end"] == 0x3d6bc26 and row["source_body_sha256"] == bodies_sha
          and row["target_sha256"] == row["placed_sha256"] and len(row["relocations"]) == 12, "window")
    body, doc = [f"research/work-items/{HERE.name}/{k}" for k in ("bodies.bin", "census.json")]
    w = dict(id=WINDOW_PREFIX, component="staking", target="node115", start=STEP, end=row["end"],
             dependency="rust-core", label="Inspect::next updating pending withdrawals (0x3d6b810)",
             evidence=doc, target_body_sha256=row["target_sha256"], source_kind="sysroot-crate rebuild",
             boundary_basis="Complete #115 FDE, ThinLTO STT_FUNC, two collector edges, CFI and report data",
             source=dict(path=body, encoding="binary", offset=0, length=1046, body_sha256=bodies_sha),
             relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={doc: census_sha, body: bodies_sha})


def bounds(src):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        (Path(tmp)/"bounds.rs").write_text(src + (HERE/"bounds.rs").read_text(encoding="utf-8"), encoding="utf-8")
        subprocess.run(lib.RUST+["--test", "bounds.rs"], cwd=tmp, check=True)
        output = subprocess.check_output(["./bounds", "tests::", "--test-threads=1"], cwd=tmp, text=True)
        names = [line for line in output.splitlines() if line.startswith("test tests::")]
        check(len(names) == 3 and all(line.endswith(" ... ok") for line in names), "boundary tests")
        return names


def build(src):
    fs = lib.tools["build"](src, lib.tools["THIN"])
    def child(fn, i):
        return lib.follow(fs, fn, fields(fn)[i])
    entry, = fs["drain"]
    parent = child(entry, 0)
    step = child(parent, 0)
    check("Inspect" in step[2].name and "4next" in step[2].name and step is child(parent, 5), "step")
    return parent, step, child


def report(node, fn):
    obj, tab, _, sec = fn
    link = list(obj.get_section_by_name(".rela"+sec.name).iter_relocations())[4]
    sym = tab.get_symbol(link["r_info_sym"])
    loc = obj.get_section(sym["st_shndx"])
    raw = loc.data()
    check(sym["st_value"] == 0 and raw == node.read(lib.UNDER, 24), "report record")
    ptr, = obj.get_section_by_name(".rela"+loc.name).iter_relocations()
    check(ptr["r_offset"] == 0 and ptr["r_info_type"] == 1, "report file")
    file = tab.get_symbol(ptr["r_info_sym"])
    off = file["st_value"] + ptr["r_addend"]
    size, line, col = struct.unpack_from("<QII", raw, 8)
    path = obj.get_section(file["st_shndx"]).data()[off:off+size]
    check(path == node.read(node.relative(lib.UNDER), size) and
          (path, line, col) == (b"l1/src/qtys/impl_wei.rs", 6, 1), "underflow attribution")
    return dict(record=raw.hex(), file=path.decode(), line=line, column=col, pointer=hex(node.relative(lib.UNDER)))


def peer(node, frames, a, fn):
    previous = Path("research/work-items/RE-008-staking-drain-collect-3d70460/census.py")
    spec = importlib.util.spec_from_file_location("drain", previous)
    drain = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(drain)
    raw, rows = fn[3].data(), fields(fn)
    old = [(r["offset"], r["kind"], r["symbol"], r["addend"]) for r in rows]
    placed = drain.place(a, raw, old)
    for r, dest in zip(rows, drain.DEST[a], strict=True):
        r["destination"] = hex(dest)
    frame = frames[a]
    check(placed == node.read(a, frame["end"]-a), "peer")
    return dict(**frame, symbol=fn[2].name, raw=raw.hex(), placed=placed.hex(), relocations=rows,
                raw_equal=sum(x == y for x,y in zip(raw, placed)), unwind=lib.cfi(node, frame, fn))


def run(node, frames, src):
    parent, step, child = build(src)
    row = lib.compare(node, frames, STEP, step)
    row["source_offset"] = 0
    row["report"] = report(node, step)
    drop = child(parent, 1)
    tree = child(step, 1)
    check(tree is child(step, 9) is child(drop, 2) is child(drop, 4), "tree calls")
    check(all(child(parent, i) is drop for i in [7, 8, 12]), "cleanup")
    peers = [peer(node, frames, a, f) for a, f in
             [(PARENT, parent), (DROP, drop), (ENTRY, child(step, 2)), (REMOVE, child(step, 6))]]
    gaps = {hex(a): lib.tools["gaps"](node, frames, a, f) for a, f in
            [(TREE, tree), (DEFAULT, child(step, 3))]}
    return row, peers, gaps


def main():
    node = lib.Node()
    frames = {r["start"]: r for r in lib.frames_of(node.data)[1]}
    slots = {a: lib.SLOTS[a] for a in [lib.MALLOC, lib.ERR, FREE, REPORT, PANIC]}
    for a, dest in slots.items():
        check(node.relative(a) == dest, "slot")
    check(node.read(RESUME, 6) == b"\xff\x25"+struct.pack("<i", 0x64ee178-RESUME-6), "PLT")
    elf = lib.ELFFile(lib.io.BytesIO(node.data))
    for table, addr, typ, name in [(".rela.dyn", lib.CMP, 6, "memcmp"), (".rela.dyn", lib.COPY, 6, "memcpy"),
                                   (".rela.plt", 0x64ee178, 7, "_Unwind_Resume")]:
        r, = [x for x in elf.get_section_by_name(table).iter_relocations() if x["r_offset"] == addr]
        check(r["r_info_type"] == typ and elf.get_section_by_name(".dynsym").get_symbol(
              r["r_info_sym"]).name == name, "import")
    edges = []
    for a, dest in [(0x3c3b87f, PARENT), (0x3c3b8c2, 0x3d5dfb0), (0x3d7047f, STEP), (0x3d70606, STEP)]:
        check(node.read(a, 5) == b"\xe8"+struct.pack("<i", dest-a-5), "call")
        edges.append([hex(a), hex(dest), node.read(a, 5).hex()])
    base = "#[allow(dead_code)] mod l1_map {\n"+BASE.read_text(encoding="utf-8")+"\n}\nuse l1_map::L1Map;\n"
    probe = (HERE/"probe.rs").read_text(encoding="utf-8")
    tests = bounds(base+probe)
    print(*tests, sep="\n")
    src = base + (HERE/"allocator.rs").read_text(encoding="utf-8") + probe
    row, peers, gaps = run(node, frames, src)
    check((row, peers, gaps) == run(node, frames, src), "two builds")
    for r in [row]+peers:
        print(hex(r["start"]), r["raw_equal"], "raw", len(r["raw"])//2, "placed", len(r["relocations"]), "fields")
    for a, g in gaps.items():
        print(a, "open", len(g["raw"])//2, "vs", len(g["target"])//2)
    raw = bytes.fromhex(row["raw"])
    mask = {i for r in row["relocations"] for i in range(r["offset"], r["offset"]+4)}
    def same(b):
        return len(b) == len(raw) and all(x == y or i in mask for i, (x, y) in enumerate(zip(raw, b)))
    hits = [hex(a) for a, f in frames.items() if f["end"]-a == len(raw) and same(node.read(a, len(raw)))]
    check(hits == [hex(STEP)] and not same(node.read(STEP+1, len(raw))), "boundary")
    variant = base + (HERE/"allocator.rs").read_text(encoding="utf-8") + probe.replace("    fn next(&mut self) -> Option<Self::Item>", "    #[inline] fn next(&mut self) -> Option<Self::Item>")
    _, inline, _ = build(variant)
    other = inline[3].data()
    check(len(other) == 987 and not same(other), "inline")
    print("Masked hits", hits, "inline", len(other))
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    doc = dict(target_sha256=lib.NODE, compiler=compiler, flags=lib.tools["FLAGS"]+lib.tools["THIN"],
               source_sha256=sha(src.encode()), base_sha256=sha(BASE.read_bytes()), records=[row], peers=peers,
               gaps=gaps, tests=tests, masked_hits=hits, slots=slots, edges=edges,
               inline=dict(raw=other.hex(), relocations=fields(inline)))
    for file, buf in [("bodies.bin", raw), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE/file).write_bytes(buf)
        check((HERE/file).read_bytes() == buf, file)
    print(lib.NODE, compiler)
    print("Two builds agree. Byte, extent and edge controls passed.")


if __name__ == "__main__":
    main()
