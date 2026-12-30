"""RE-008 #3928. Compare the consuming owner-to-signer projection in its map caller."""
from pathlib import Path
import importlib.util
import io
import json
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
base = HERE.parent/"RE-008-staking-reward-rows-3dce3c0/census.py"
spec = importlib.util.spec_from_file_location("reward_rows", base)
lib = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lib)
check, sha, fields, follow = lib.check, lib.sha, lib.fields, lib.follow
WINDOW_PREFIX = "node115-staking-signer-rows-3dbfff0"
MAP, COL, NEXT, DEDUP, TREE, DROP = 0x3bcb9a0, 0x3dbfff0, 0x3905690, 0x3d99000, 0x388de40, 0x3d8c370
SHORT, PACK, BULK, SHRINK = 0x436ca80, 0x3d78220, 0x3550da0, 0x4563680
ERR, MALLOC, FREE, RESUME, CMP = lib.ERR, lib.MALLOC, lib.FREE, lib.RESUME, lib.CMP
PROFILE, RESERVE, MOVE, COPY = lib.PROFILES, lib.RESERVE, lib.MOVE, lib.COPY
CLEANUP = 0x64df4c0
# Configure this private verifier instance with the signer specialization's call graph.
lib.BULK = BULK
lib.SLOTS.update({0x64e92c8: 0x36f4e20, 0x64e9090: 0x36e7510, CLEANUP: 0x1680cab})
lib.NAMES.update({NEXT: "dying_next", COL: "SpecFromIter", DROP: "drop_in_place",
                  TREE: "BTreeMap", PACK: "from_iter", BULK: "bulk_push", DEDUP: "dedup_by",
                  SHRINK: "shrink_to", SHORT: "insertion_sort_shift_left", CLEANUP: "panic_in_cleanup",
                  0x64e92c8: "driftsort_main", 0x64e9090: "driftsort_main"})
lib.PLAN = {
    MAP: [COL, DEDUP, TREE, SHRINK, SHORT, 0x64e92c8, FREE, RESUME],
    COL: [NEXT, CMP, PROFILE, FREE, ERR, MALLOC, NEXT, CMP, PROFILE, RESERVE, FREE,
          NEXT, NEXT, DROP, FREE, RESUME, CLEANUP, DROP, RESUME, CLEANUP],
    PROFILE: [CMP]*5, RESERVE: [ERR, 0x43bd550, ERR], DROP: [FREE, NEXT], SHORT: [CMP],
    DEDUP: [], TREE: [PACK, MALLOC, BULK, FREE, SHORT, 0x64df490, 0x64e9090, FREE, RESUME],
    PACK: [FREE, MOVE, RESERVE, COPY, RESUME, FREE, FREE, RESUME],
    BULK: [MALLOC, MALLOC, MALLOC, FREE, MOVE, COPY, MOVE, MOVE, COPY, COPY,
           0x64df490, 0x64df490, 0x4585c0, 0x64650b0, 0x64df730, 0x797cfc, 0x6465038,
           0x64df730, 0x64df490, 0x64650c8, 0x64df830, 0x797ed4, 0x64651a0, 0x64df730,
           FREE, FREE, RESUME],
}


def build_delta(records, bodies_sha, census_sha):
    row, = records
    check(row["start"] == COL and row["end"] == 0x3dc0732 and row["source_body_sha256"] == bodies_sha
          and row["target_sha256"] == row["placed_sha256"] and len(row["relocations"]) == 20, "window")
    body, doc = [f"research/work-items/{HERE.name}/{k}" for k in ("bodies.bin", "census.json")]
    w = dict(id=WINDOW_PREFIX, component="staking", target="node115", start=COL, end=row["end"],
             label="Snapshot signer projection with profile lookup and owner fallback (0x3dbfff0)",
             evidence=doc, target_body_sha256=row["target_sha256"],
             source_kind="first-party clean-room Rust rebuild",
             boundary_basis="Complete #115 FDE, post-ThinLTO STT_FUNC, CFI and LSDA",
             source=dict(path=body, encoding="binary", offset=0, length=1858, body_sha256=bodies_sha),
             relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={doc: census_sha, body: bodies_sha})


def bounds(up, down):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        source = up + down[down.index("#[unsafe(no_mangle)]"):down.index("pub fn other")].rsplit("#[unsafe", 1)[0]
        (Path(tmp)/"bounds.rs").write_text(source + (HERE/"bounds.rs").read_text(encoding="utf-8"), encoding="utf-8")
        subprocess.run(lib.RUST + ["bounds.rs"], cwd=tmp, check=True)
        return subprocess.check_output(["./bounds"], cwd=tmp, text=True).strip()


def root(fs):
    entry, = fs["owners"]
    row, = fields(entry)
    check("L1Map" in row["symbol"], "entry")
    return follow(fs, entry, row)


def run(node, frames, pair):
    fs, tables = pair
    functions = {MAP: root(fs)}
    twins = []
    for parent in (MAP, COL, DROP, TREE, PACK, RESERVE):
        fn = functions[parent]
        for row, dst in zip(fields(fn), lib.PLAN[parent], strict=True):
            if row["kind"] != 4 or dst == RESUME:
                continue
            child = follow(fs, fn, row)
            if dst in functions and functions[dst] is not child:
                check(dst == SHORT, "unexpected duplicate")
                twins.append(lib.compare(node, frames, dst, child)["symbol"])
            else:
                functions[dst] = child
    matches, gaps = {}, {}
    for va, fn in functions.items():
        if va in lib.PLAN:
            matches[hex(va)] = lib.compare(node, frames, va, fn)
        else:
            gaps[hex(va)] = lib.tools["gaps"](node, frames, va, fn)
    data = lib.constants(node, functions[BULK], tables, BULK)
    return matches, gaps, data, twins


def main():
    node = lib.Node()
    frames = {r["start"]: r for r in lib.frames_of(node.data)[1]}
    check(frames[0x4224b30]["end"] == 0x42258c8 and
          node.read(0x42254aa, 5) == b"\xe8"+struct.pack("<i", MAP-0x42254af), "outer")
    for slot, dest in lib.SLOTS.items():
        check(node.relative(slot) == dest, "slot")
    check(node.read(RESUME, 6) == b"\xff\x25"+struct.pack("<i", 0x64ee178-RESUME-6), "PLT")
    elf = ELFFile(io.BytesIO(node.data))
    for table, addr, typ, name in [(".rela.dyn", CMP, 6, "memcmp"), (".rela.dyn", MOVE, 6, "memmove"),
                                   (".rela.dyn", COPY, 6, "memcpy"), (".rela.plt", 0x64ee178, 7, "_Unwind_Resume")]:
        r, = [x for x in elf.get_section_by_name(table).iter_relocations() if x["r_offset"] == addr]
        check(r["r_info_type"] == typ and
              elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == name, "import")
    up, down = [(HERE/k).read_text(encoding="utf-8") for k in ("bridge.rs", "probe.rs")]
    tests = bounds(up, down)
    print(tests)
    check(tests == "128 signer cases", "boundaries")
    result = run(node, frames, lib.build(up, down))
    check(result == run(node, frames, lib.build(up, down)), "two builds")
    matches, gaps, data, twins = result
    for key, r in matches.items():
        print(key, "raw", r["raw_equal"], "placed", r["end"]-r["start"],
              "fields", len(r["relocations"]), "LSDA", len(r["unwind"]["lsda"])//2,
              "extra CFI nops", r["unwind"]["extra_nops"])
    for key, r in gaps.items():
        print(key, "unmatched", len(r["raw"])//2, "vs", len(r["target"])//2,
              "non-field differences", len(r["non_field_differences"] or []) or "unaligned")
    row = matches.pop(hex(COL))
    row["source_offset"] = 0
    raw = bytes.fromhex(row["raw"])
    mask = {i for r in row["relocations"] for i in range(r["offset"], r["offset"]+4)}
    hits = []
    for va, frame in frames.items():
        if frame["end"]-va == len(raw):
            target = node.read(va, len(raw))
            if all(i in mask or x == y for i, (x, y) in enumerate(zip(raw, target, strict=True))):
                hits.append(hex(va))
    check(hex(COL) in hits, "collector scan")
    print("Masked hits", hits)
    controls = {}
    for key, change, variant in [
        ("inline", up.replace("    pub fn get", "    #[inline]\n    pub fn get"), down),
        ("first", up.replace("std::mem::swap(a, b);", ""), down),
        ("by_value", up, down.replace("*ctx.profiles.get(&owner).map_or(&owner, |p| &p.signer)",
                                      "ctx.profiles.get(&owner).map_or(owner, |p| p.signer)")),
    ]:
        fs, _ = lib.build(change, variant)
        parent = root(fs)
        col = follow(fs, parent, fields(parent)[0])[3].data()
        dup = follow(fs, parent, fields(parent)[1])[3].data()
        check((col == raw) == (key == "first"), "collector negative")
        check((dup.hex() == matches[hex(DEDUP)]["raw"]) == (key != "first"), "dedup negative")
        controls[key] = dict(collector=col.hex(), dedup=dup.hex())
        print(key, "collector", len(col), "dedup", len(dup))
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    doc = dict(target_sha256=lib.NODE, compiler=compiler, bridge=lib.UP, downstream=lib.DOWN,
               sources=[sha(s.encode()) for s in (up, down)], records=[row], context=matches,
               gaps=gaps, data=data, tests=tests, masked_hits=hits, controls=controls,
               sort_aliases=twins, outer=frames[0x4224b30])
    for file, buf in [("bodies.bin", raw), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE/file).write_bytes(buf)
        check((HERE/file).read_bytes() == buf, file)
    print(lib.NODE, compiler)
    print("Two builds agree. Byte, extent and edge controls passed.")


if __name__ == "__main__":
    main()
