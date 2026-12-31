"""RE-008 #3928. Resolve the two identical rebuilt dedup symbols using their actual caller edges."""
from pathlib import Path
import json
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
SOURCE = ITEMS/"RE-008-node115-staking-identity-batch-25/probe.rs"
lib = runpy.run_path(str(ITEMS/"RE-008-staking-row208-3bcbc80/census.py"))
check, sha, fields, follow = [lib[k] for k in ("check", "sha", "fields", "follow")]
WINDOW_PREFIX = "node115-staking-stake-dedup-3d9b3f0"
DEDUP, PEER = 0x3d9b3f0, 0x3d99e80
PLAN = {
    72: (0x3bcb550, [0x3dd9480, DEDUP, 0x38875a0, 0x4566a90, 0x4371b90, 0x64e91a0, 0x64df4a0, 0x63f0a50]),
    120: (0x3bcb810, [0x3dce3c0, PEER, 0x3885000, 0x4568770, 0x4370660, 0x64e93e0, 0x64df4a0, 0x63f0a50]),
}
SLOTS = {0x64e91a0: 0x36ed870, 0x64e93e0: 0x36fce70, 0x64df4a0: 0x635de30}
NAMES = ("Vec", "8dedup_by", "BTreeMap", "shrink_to", "insertion_sort_shift_left",
         "driftsort_main", "_rjem_sdallocx", "_Unwind_Resume")


def build_delta(records, bodies_sha, census_sha):
    row, = records
    check(row["start"] == DEDUP and row["end"] == 0x3d9b555 and
          row["target_sha256"] == row["source_body_sha256"] == bodies_sha, "window")
    body, doc = [str(ITEMS/HERE.name/f) for f in ("bodies.bin", "census.json")]
    w = dict(id=WINDOW_PREFIX, component="staking", dependency="rust-alloc", target="node115",
             start=DEDUP, end=row["end"], label="Stake weight Vec dedup_by on 32-byte keys (0x3d9b3f0)",
             target_body_sha256=bodies_sha, evidence=doc, source_kind="sysroot-crate rebuild",
             boundary_basis="Complete #115 FDE, STT_FUNC, CFI and placed caller at 0x3bcb550",
             source=dict(path=body, encoding="binary", offset=0, length=357, body_sha256=bodies_sha))
    return dict(windows=[w], evidence_sha256={body: bodies_sha, doc: census_sha})


def chain(fs, width):
    entry, = fs[f"trigger_k32_u64_{width}"]
    edge, = fields(entry)
    parent = follow(fs, entry, edge)
    check("L1Map" in parent[2].name and "9from_iter" in parent[2].name, "map")
    rel, = [r for r in fields(parent) if "dedup_by" in r["symbol"]]
    return parent, follow(fs, parent, rel)


def compare(node, frames, src):
    fs = lib["build"](src)
    callers = []
    helpers = []
    for width, (va, plan) in PLAN.items():
        parent, helper = chain(fs, width)
        helpers.append(helper)
        body = parent[3].data()
        rels = fields(parent)
        for r, dest, name in zip(rels, plan, NAMES, strict=True):
            p = r["offset"]
            check(name in r["symbol"], "symbol")
            if dest in SLOTS:
                check(r["kind"] == 9 and body[p-2:p] == b"\xff\x15" and
                      node.relative(dest) == SLOTS[dest], "slot")
            else:
                check(r["kind"] == 4 and body[p-1] == 0xe8 and
                      (dest in frames or dest == 0x63f0a50), "direct")
            r["destination"] = hex(dest)
        size = frames[va]["end"]-va
        target = node.read(va, size)
        check(lib["place"](body, va, size, rels, plan) == target, "caller")
        swapped = plan.copy()
        swapped[1] = PEER if width == 72 else DEDUP
        check(lib["place"](body, va, size, rels, swapped) != target, "wrong callee")
        callers.append(dict(**frames[va], symbol=parent[2].name, raw=body.hex(), target=target.hex(),
                            relocations=rels, unwind=lib["cfi"](node, frames[va], parent)))
    one, two = helpers
    raw = one[3].data()
    check(one[2].name != two[2].name and raw == two[3].data() and
          not fields(one) and not fields(two), "two relocation-free copies")
    frame = frames[DEDUP]
    target = node.read(DEDUP, frame["end"]-DEDUP)
    check(raw == target and len(raw) == 357, "complete raw match")
    peer = node.read(PEER, frames[PEER]["end"]-PEER)
    diffs = [i for i, (x, y) in enumerate(zip(raw, peer, strict=True)) if x != y]
    check(len(diffs) == 37, "wrong sibling")
    hits = [hex(v) for v, f in frames.items() if f["end"]-v == len(raw) and node.read(v, len(raw)) == raw]
    check(hits == [hex(DEDUP)], "unique full FDE")
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        check(bad != target, "mutation")
    for bad in (raw[:-1], raw+b"\0", node.read(DEDUP+1, len(raw)), peer):
        check(bad != target, "boundary or sibling")
    return dict(**frame, raw=raw.hex(), source_offset=0, symbol=one[2].name, relocations=[],
                source_body_sha256=sha(raw), target_sha256=sha(target), unwind=lib["cfi"](node, frame, one),
                callers=callers, other_symbol=two[2].name, peer=peer.hex(), differing_offsets=diffs, hits=hits)


def main():
    node = lib["Node"]()
    frames = {f["start"]: f for f in lib["eh_frame_records"](node.data)[1]}
    src = SOURCE.read_text()
    row = compare(node, frames, src)
    check(row == compare(node, frames, src), "two builds")
    raw = bytes.fromhex(row["raw"])
    for parent in row["callers"]:
        edge = parent["relocations"][1]
        print(hex(parent["start"]), "placed", len(parent["raw"])//2, "call",
              hex(parent["start"]+edge["offset"]-1), "to", edge["destination"])
    print("Complete raw hits", row["hits"], len(raw), "bytes. Sibling differences", len(row["differing_offsets"]))
    negative = src.replace("std::mem::swap(a, b);", "")
    fs = lib["build"](negative)
    entry, = fs["trigger_k32_u64_72"]
    parent = follow(fs, entry, fields(entry)[0])
    other = parent[3].data()
    check(len(other) != 359 and not any("dedup_by" in r["symbol"] for r in fields(parent)), "keep-first")
    print("Keep-first caller", len(other), "bytes, no dedup_by edge")
    rust = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes"]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        model = ("use std::collections::{BTreeMap, VecDeque};\n" +
                 src[src.index("#[derive(Clone"):src.index("pub struct DropRowA")] +
                 src[src.index("pub enum L1Map"):src.index("macro_rules! def_iter")] +
                 (HERE/"bounds.rs").read_text())
        (Path(tmp)/"cases.rs").write_text(model)
        subprocess.run(rust+["cases.rs"], cwd=tmp, check=True)
        result = subprocess.check_output(["./cases"], cwd=tmp, text=True).strip()
        check(result == "864 map cases", "cases")
        print(result)
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    doc = dict(target_sha256=lib["NODE"], compiler=compiler, flags=lib["FLAGS"]+lib["RLIB"],
               source=str(SOURCE), source_sha256=sha(src.encode()), records=[row], keep_first=other.hex())
    for name, data in (("bodies.bin", raw), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())):
        if sys.argv[1:] == ["--write"]:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    print(lib["NODE"], compiler)
    print("Two builds, caller switches, extent, CFI and byte controls passed.")


if __name__ == "__main__":
    main()
