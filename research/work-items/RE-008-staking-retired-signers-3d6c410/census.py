"""RE-008 #3928. Resolve the retirement filter and its direct BTreeMap edges."""
from pathlib import Path
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
base = Path("research/work-items")/"RE-008-staking-reward-rows-3dce3c0/census.py"
spec = importlib.util.spec_from_file_location("reward_rows", base)
lib = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lib)
check, sha, fields, follow = lib.check, lib.sha, lib.fields, lib.follow
WINDOW_PREFIX = "node115-staking-retired-signers-3d6c410"
COL, STEP, CALLER = 0x3d6c410, 0x37c3db0, 0x3c3f780
RESERVE, UNWRAP = lib.RESERVE, 0x64df830
LOCS = [0x646ebd8, 0x646aa60]
lib.DOWN[6] = "-Ccodegen-units=4"
lib.DOWN[8] = "-Cllvm-args=-import-instr-limit=50"
lib.PLAN[COL] = [STEP, lib.MALLOC, STEP, RESERVE, lib.ERR, lib.FREE, lib.RESUME]
lib.NAMES[STEP] = "4next"


def build_delta(records, bodies_sha, census_sha):
    row, = records
    check(row["start"] == COL and row["end"] == 0x3d6c78d and row["source_body_sha256"] == bodies_sha
          and row["target_sha256"] == row["placed_sha256"] and len(row["relocations"]) == 7, "window")
    body, doc = [f"research/work-items/{HERE.name}/{k}" for k in ("bodies.bin", "census.json")]
    w = dict(id=WINDOW_PREFIX, component="staking", target="node115", start=COL, end=row["end"],
             dependency="rust-alloc", label="Retired signer Vec collection before history pruning (0x3d6c410)",
             evidence=doc, target_body_sha256=row["target_sha256"], source_kind="sysroot-crate rebuild",
             boundary_basis="Complete #115 FDE, post-ThinLTO STT_FUNC, LSDA, CFI and direct tree edges",
             source=dict(path=body, encoding="binary", offset=0, length=893, body_sha256=bodies_sha),
             relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={doc: census_sha, body: bodies_sha})


def bounds(up, down):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        source = up + down.split("use bridge::*;")[1].split("#[cfg(not(test))]")[0]
        (Path(tmp)/"bounds.rs").write_text(source + (HERE/"bounds.rs").read_text(encoding="utf-8"), encoding="utf-8")
        subprocess.run(lib.RUST + ["bounds.rs"], cwd=tmp, check=True)
        return subprocess.check_output(["./bounds"], cwd=tmp, text=True).strip()


def tree(node, frames, fn):
    obj, tab, sym, sec = fn
    raw = sec.data()
    refs = fields(fn)
    check("btree..map..Iter" in sym.name and "4next" in sym.name and len(raw) == 552, "direct iterator")
    plan = [LOCS[0], UNWRAP, LOCS[1], UNWRAP]
    data = []
    for field, dest in zip(refs, plan, strict=True):
        field["destination"] = hex(dest)
        if dest == UNWRAP:
            check(field["kind"] == 9 and "unwrap_failed" in field["symbol"], "unwrap")
            continue
        loc = obj.get_section_by_name(field["symbol"])
        check(field["kind"] == 2 and loc.data() == node.read(dest, 24), "location")
        pointer, = obj.get_section_by_name(".rela"+loc.name).iter_relocations()
        check(pointer["r_info_type"] == 1 and pointer["r_offset"] == pointer["r_addend"] == 0, "path ref")
        path = obj.get_section(tab.get_symbol(pointer["r_info_sym"])["st_shndx"]).data()
        size, line, col = struct.unpack_from("<QII", loc.data(), 8)
        check(path[size:] == bytes(1), "path terminator")
        path = path[:size]
        check(path.endswith(b"btree/navigate.rs") and path == node.read(node.relative(dest), size), "path")
        data.append(dict(location=hex(dest), path=path.decode(), line=line, column=col))
    frame = frames[STEP]
    placed = lib.place(raw, STEP, frame["end"]-STEP, refs, plan)
    check(placed == node.read(STEP, len(raw)), "tree placement")
    return dict(**frame, symbol=sym.name, raw=raw.hex(), placed=placed.hex(), relocations=refs,
                locations=data, unwind=lib.cfi(node, frame, fn))


def collector(up, down):
    fs, _ = lib.build(up, down)
    entry, = fs["expired"]
    edge, = fields(entry)
    fn = follow(fs, entry, edge)
    check("SpecFromIterNested" in fn[2].name, "collector")
    return fs, fn


def run(node, frames, up, down):
    fs, fn = collector(up, down)
    row = lib.compare(node, frames, COL, fn)
    row["source_offset"] = 0
    edges = fields(fn)
    first, again, reserve = [follow(fs, fn, edges[i]) for i in (0, 2, 3)]
    check(first is again, "same tree step")
    step = tree(node, frames, first)
    vec = lib.compare(node, frames, RESERVE, reserve)
    grow = follow(fs, reserve, fields(reserve)[1])
    gap = lib.tools["gaps"](node, frames, 0x43bd550, grow)
    return row, step, vec, gap


def main():
    node = lib.Node()
    frames = {r["start"]: r for r in lib.frames_of(node.data)[1]}
    site = 0x3c3fdad
    check(CALLER < site < frames[CALLER]["end"] and
          node.read(site, 5) == b"\xe8"+struct.pack("<i", COL-site-5), "incoming")
    slots = {slot: lib.SLOTS[slot] for slot in (lib.MALLOC, lib.FREE, lib.ERR, UNWRAP)}
    for slot, dest in slots.items():
        check(node.relative(slot) == dest, "GOT")
    check(node.read(lib.RESUME, 6) == b"\xff\x25"+struct.pack("<i", 0x64ee178-lib.RESUME-6), "PLT")
    elf = lib.ELFFile(lib.io.BytesIO(node.data))
    rel, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64ee178]
    check(rel["r_info_type"] == 7 and elf.get_section_by_name(".dynsym").get_symbol(
          rel["r_info_sym"]).name == "_Unwind_Resume", "resume")
    up, down = [(HERE/k).read_text(encoding="utf-8") for k in ("bridge.rs", "probe.rs")]
    tests = bounds(up, down)
    print(tests, flush=True)
    row, step, vec, gap = run(node, frames, up, down)
    check((row, step, vec, gap) == run(node, frames, up, down), "two builds")
    raw = bytes.fromhex(row["raw"])
    print(hex(COL), row["raw_equal"], "raw", len(raw), "placed, LSDA", row["unwind"]["lsda"])
    print("Same build", hex(STEP), len(step["raw"])//2, hex(RESERVE), len(vec["raw"])//2, "placed")
    print("Grow open", len(gap["raw"])//2, "vs", len(gap["target"])//2)
    mask = {i for r in row["relocations"] for i in range(r["offset"], r["offset"]+4)}
    def diffs(other):
        return [i for i, (x, y) in enumerate(zip(raw, other, strict=True)) if x != y and i not in mask]
    hits = [hex(a) for a, f in frames.items() if f["end"]-a == len(raw) and not diffs(node.read(a, len(raw)))]
    print("Masked hits", hits)
    check(hits == [hex(COL)] and diffs(node.read(COL+1, len(raw))), "boundary")
    _, variant = collector(up, down.replace("*epoch >", "*epoch >="))
    wrong = variant[3].data()
    changed = diffs(wrong)
    check(changed and fields(variant) == [{k: v for k, v in r.items() if k != "destination"}
                                        for r in row["relocations"]], "inclusive")
    print("Inclusive expiry changes", changed)
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    doc = dict(target_sha256=lib.NODE, compiler=compiler, bridge=lib.UP, downstream=lib.DOWN,
               sources=[sha(s.encode()) for s in (up, down)], records=[row], caller=frames[CALLER],
               incoming=[hex(site), node.read(site, 5).hex()], slots=slots, tree=step, reserve=vec,
               grow_gap=gap, tests=tests, masked_hits=hits, inclusive=dict(raw=wrong.hex(), changes=changed))
    for file, buf in [("bodies.bin", raw), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE/file).write_bytes(buf)
        check((HERE/file).read_bytes() == buf, file)
    print(lib.NODE, compiler)
    print("Two builds agree. Byte, extent and edge controls passed.")


if __name__ == "__main__":
    main()
