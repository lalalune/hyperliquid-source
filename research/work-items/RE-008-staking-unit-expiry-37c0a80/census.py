"""RE-008 #3928. Distinguish the unit and signer expiry scans by their caller edges."""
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
WINDOW_PREFIX = "node115-staking-unit-expiry-37c0a80"
COL, NEXT, FIRST, CHAIN, SIGNER = 0x37c0a80, 0x37cd3f0, 0x4230410, 0x3d3bb60, 0x37c2600
lib.NAMES[NEXT] = "4next"
lib.PLAN = {COL: [NEXT]}


def build_delta(records, bodies_sha, census_sha):
    row, = records
    check(row["start"] == COL and row["end"] == 0x37c0be6 and row["source_body_sha256"] == bodies_sha
          and row["target_sha256"] == row["placed_sha256"] and len(row["relocations"]) == 1, "window")
    body, doc = [f"research/work-items/{HERE.name}/{k}" for k in ("bodies.bin", "census.json")]
    w = dict(id=WINDOW_PREFIX, component="staking", target="node115", start=COL, end=row["end"],
             label="Pending vote expiry scan over unit keys (0x37c0a80)",
             evidence=doc, target_body_sha256=row["target_sha256"],
             source_kind="first-party clean-room Rust rebuild",
             boundary_basis="Complete #115 FDE, post-ThinLTO STT_FUNC, CFI and direct tree edge",
             source=dict(path=body, encoding="binary", offset=0, length=358, body_sha256=bodies_sha),
             relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={doc: census_sha, body: bodies_sha})


def bounds(up, down):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        source = up + down[down.index("type Key"):down.index("pub fn other")].rsplit("#[unsafe", 1)[0]
        (Path(tmp)/"bounds.rs").write_text(source + (HERE/"bounds.rs").read_text(encoding="utf-8"), encoding="utf-8")
        subprocess.run(lib.RUST + ["bounds.rs"], cwd=tmp, check=True)
        return subprocess.check_output(["./bounds"], cwd=tmp, text=True).strip()


def scans(fs):
    chain, = [g for name, group in fs.items() if "chain..Chain" in name and "8try_fold" in name for g in group]
    first, = [g for name, group in fs.items() if "8call_mut" in name for g in group
              if any("8try_fold" in r["symbol"] for r in fields(g))]
    left, right = [follow(fs, chain, r) for r in fields(chain)]
    direct = [follow(fs, first, r) for r in fields(first) if "8try_fold" in r["symbol"]]
    check(direct[0] is left and direct[1] is right and len(direct) == 2, "shared scans")
    return first, chain, left, right


def run(node, frames, up, down):
    fs, _ = lib.build(up, down)
    first, chain, signer, unit = scans(fs)
    row = lib.compare(node, frames, COL, unit)
    row["source_offset"] = 0
    edge, = fields(unit)
    check(edge["offset"] == 292 and "btree" in edge["symbol"], "tree next")
    tree = follow(fs, unit, edge)
    collector, = [g for name, group in fs.items() if "spec_from_iter_nested" in name for g in group]
    check(any("8call_mut" in r["symbol"] and follow(fs, collector, r) is first
              for r in fields(collector)), "collector to predicate")
    gaps = {hex(va): lib.tools["gaps"](node, frames, va, fn) for va, fn in
            [(FIRST, first), (CHAIN, chain), (SIGNER, signer), (NEXT, tree), (0x3d6e9d0, collector)]}
    return row, gaps


def main():
    node = lib.Node()
    frames = {r["start"]: r for r in lib.frames_of(node.data)[1]}
    edges = []
    for src, dst in [(0x3d6eaa3, FIRST), (0x3d6ed05, CHAIN), (0x423069a, SIGNER),
                     (0x42306c0, COL), (0x3d3bb77, SIGNER), (0x3d3bba5, COL), (0x37c0ba3, NEXT)]:
        raw = node.read(src, 5)
        check(raw == b"\xe8"+struct.pack("<i", dst-src-5), "node edge")
        edges.append([hex(src), hex(dst), raw.hex()])
    up, down = [(HERE/k).read_text(encoding="utf-8") for k in ("bridge.rs", "probe.rs")]
    tests = bounds(up, down)
    print(tests)
    check(tests == "756 expiry cases, 63 wrapped iterator cases", "case count")
    row, gaps = run(node, frames, up, down)
    check((row, gaps) == run(node, frames, up, down), "two builds")
    raw = bytes.fromhex(row["raw"])
    print(hex(COL), "raw", row["raw_equal"], "placed", len(raw), "CFI nops", row["unwind"]["extra_nops"])
    hits = []
    for va, frame in frames.items():
        if frame["end"] - va != len(raw):
            continue
        target = node.read(va, len(raw))
        if target[:292] == raw[:292] and target[296:] == raw[296:]:
            hits.append([hex(va), hex(va+296+struct.unpack_from("<i", target, 292)[0])])
    print("Masked hits and destinations", hits)
    check([hex(COL), hex(NEXT)] in hits, "hit")
    for va, gap in gaps.items():
        print(va, "gap", len(gap["raw"])//2, "vs", len(gap["target"])//2)
    controls = {}
    for key, variant in [("borrow", down.replace("all(move |", "all(|")),
                         ("derived", down.replace("move |t| t.due(&now)", "|t| *t <= now"))]:
        fs, _ = lib.build(up, variant)
        other = scans(fs)[3][3].data()
        check(other != raw, "variant")
        controls[key] = other.hex()
        print(key, len(other))
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    doc = dict(target_sha256=lib.NODE, compiler=compiler, bridge=lib.UP, downstream=lib.DOWN,
               sources=[sha(s.encode()) for s in (up, down)], records=[row], edges=edges,
               gaps=gaps, tests=tests, masked_hits=hits, controls=controls)
    for file, buf in [("bodies.bin", raw), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE/file).write_bytes(buf)
        check((HERE/file).read_bytes() == buf, file)
    print(lib.NODE, compiler)
    print("Two builds agree. Byte, extent and edge controls passed.")


if __name__ == "__main__":
    main()
