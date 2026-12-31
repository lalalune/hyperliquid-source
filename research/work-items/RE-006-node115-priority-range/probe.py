"""MIT. RE-006 priority range: L1Map<PriorityKey, usize>::range 0x4dce580 and its two partition_point helpers.

  python3 research/work-items/RE-006-node115-priority-range/probe.py           static: bodies.bin vs target
  python3 research/work-items/RE-006-node115-priority-range/probe.py --build   cargo +1.95.0 rebuild of crate/,
                                                                               rewrites bodies.bin, records.json
                                                                               and windows.json
  python3 research/work-items/RE-006-node115-priority-range/probe.py --key-u32 negative control: priority u32
"""
import glob
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = "research/work-items/RE-006-node115-priority-range"
spec = importlib.util.spec_from_file_location(
    "lc", ROOT / "research/work-items/RE-006-node115-link-cgu-a-twins/verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

TARGETS = {
    "0x57f2e20": ("VecDeque<(PriorityKey, usize)>::partition_point(|(k, _)| k <= key)", "15partition_point17"),
    "0x57f30a0": ("VecDeque<(PriorityKey, usize)>::partition_point(|(k, _)| k < key)", "15partition_point17"),
    "0x4dce580": ("L1Map<PriorityKey, usize>::range((Bound, Bound))", "5range17"),
    "0x4e188f0": ("<l1_map::Range<PriorityKey, usize> as Iterator>::next", "Iterator$GT$4next17"),
}


def compare(tgt, body, rels=()):
    return {
        "raw_equal": tgt == body,
        "relocation_qualified": tgt != body and bool(rels) and v.census.qualify(body, tgt, list(rels)) is not None,
        "exact_normalized_diff_lines": v.ndiff(v.norm(v.insns(tgt, 0), False), v.norm(v.insns(body, 0), False)),
        "structural_diff_lines": v.ndiff(v.norm(v.insns(tgt, 0), True), v.norm(v.insns(body, 0), True)),
    }


def rank(c):
    return (not (c["raw_equal"] or c["relocation_qualified"]), c["structural_diff_lines"], c["exact_normalized_diff_lines"])


def compile_crate(crate):
    out = tempfile.mkdtemp(prefix="re006-prange-")
    env = dict(os.environ, CARGO_TARGET_DIR=out)
    subprocess.run(["cargo", "+1.95.0", "rustc", "--bin", "map-probe", "--release", "--locked", "--",
                    "--emit=obj,link", "-C", "save-temps"], cwd=crate, env=env, check=True,
                   capture_output=True)
    return out


def key_u32():
    import shutil
    tmp = Path(tempfile.mkdtemp(prefix="re006-prange-u32-"))
    crate = tmp / "crate"
    shutil.copytree(HERE / "crate", crate)
    toml = (crate / "Cargo.toml").read_text().replace("../../../../src", str(ROOT / "src"))
    (crate / "Cargo.toml").write_text(toml)
    roots = (crate / "roots.rs").read_text()
    assert roots.count("pub priority: std::cmp::Reverse<u32>,") == 1
    (crate / "roots.rs").write_text(roots.replace("pub priority: std::cmp::Reverse<u32>,", "pub priority: u32,"))
    out = compile_crate(crate)
    data, text, ends = v.census.load_target()
    for key in ("0x57f2e20", "0x57f30a0"):
        a = int(key, 16)
        tgt = v.census.tbytes(data, text, a, ends[a])
        best = None
        for p in sorted(glob.glob(out + "/release/deps/map_probe-*.rcgu.o")):
            raw = open(p, "rb").read()
            if raw[:4] != b"\x7fELF":
                continue
            for syms, body, rels in v.census.object_functions(raw):
                if any("15partition_point17" in s for s in syms):
                    c = compare(tgt, body)
                    if best is None or rank(c) < rank(best):
                        best = c
        print("priority: u32", key, best)
    shutil.rmtree(tmp)


def build():
    out = compile_crate(HERE / "crate")
    data, text, ends = v.census.load_target()
    bodies, rows, windows, relocs = bytearray(), [], [], []
    for key, (label, pat) in TARGETS.items():
        a = int(key, 16)
        tgt = v.census.tbytes(data, text, a, ends[a])
        best = None
        for p in sorted(glob.glob(out + "/release/deps/map_probe-*.rcgu.o")):
            raw = open(p, "rb").read()
            if raw[:4] != b"\x7fELF":
                continue
            for syms, body, rels in v.census.object_functions(raw):
                if any(pat in s for s in syms):
                    c = compare(tgt, body, rels)
                    if best is None or rank(c) < rank(best[0]):
                        best = (c, body, sorted(syms)[0], rels)
        c, body, sym, rels = best
        nrel = len(rels)
        row = dict(target=key, target_size=len(tgt), label=label, symbol=sym, offset=len(bodies),
                   size=len(body), object_relocations=nrel, relocations=rels if c["relocation_qualified"] else [], body_sha256=hashlib.sha256(body).hexdigest(),
                   target_sha256=hashlib.sha256(tgt).hexdigest(), **c)
        rows.append(row)
        if (c["raw_equal"] and nrel == 0) or c["relocation_qualified"]:
            reloc = None
            if c["relocation_qualified"]:
                reloc = {"path": PACKET + "/windows.json", "pointer": ["relocations", len(relocs)]}
                relocs.append(rels)
            windows.append({
                "id": "node115-re006-prange-%x" % a,
                "label": label + " (RE-006 level priority range)",
                "component": "orderbook",
                "target": "node115",
                "start": a,
                "end": a + len(tgt),
                "target_body_sha256": row["target_sha256"],
                "source": {"path": PACKET + "/bodies.bin", "encoding": "binary", "offset": row["offset"],
                           "body_sha256": row["body_sha256"]},
                "source_kind": "sysroot-crate rebuild" if label.startswith("VecDeque") else "first-party rebuild",
                "boundary_basis": ("Complete .eh_frame .text FDE raw-equal to a rustc 1.95.0 ThinLTO probe instance "
                                   "with no relocations (RE-006 priority range)") if reloc is None else
                                  ("Complete .eh_frame .text FDE equal to a rustc 1.95.0 ThinLTO probe instance outside "
                                   "its relocation fields, relocation-qualified (RE-006 priority range)"),
                "evidence": PACKET + "/README.md",
                "relocations": reloc,
            })
            if label.startswith("VecDeque"):
                windows[-1]["dependency"] = "rust-alloc"
        bodies += body
    (HERE / "bodies.bin").write_bytes(bodies)
    (HERE / "records.json").write_text(json.dumps({"rows": rows}, indent=1, sort_keys=True) + "\n")
    tsha = json.loads((ROOT / "research/byte-windows.json").read_text())["targets"]["node115"]["sha256"]
    (HERE / "windows.json").write_text(json.dumps({"target": {"sha256": tsha}, "windows": windows, "relocations": relocs},
                                                  indent=1, sort_keys=True) + "\n")


def check():
    data, text, ends = v.census.load_target()
    bodies = (HERE / "bodies.bin").read_bytes()
    rows = json.loads((HERE / "records.json").read_text())["rows"]
    wins = {w["start"]: w for w in json.loads((HERE / "windows.json").read_text())["windows"]}
    ok = True
    for r in rows:
        a = int(r["target"], 16)
        tgt = v.census.tbytes(data, text, a, ends[a])
        body = bodies[r["offset"]:r["offset"] + r["size"]]
        c = compare(tgt, body, r.get("relocations", []))
        good = (hashlib.sha256(body).hexdigest() == r["body_sha256"]
                and hashlib.sha256(tgt).hexdigest() == r["target_sha256"]
                and all(c[k] == r[k] for k in c))
        w = wins.get(a)
        if w is not None:
            good &= ((c["raw_equal"] or c["relocation_qualified"]) and w["end"] == a + len(tgt) and w["source"]["offset"] == r["offset"]
                     and w["source"]["body_sha256"] == r["body_sha256"])
        ok &= good
        print(r["target"], r["target_size"], "B", r["label"], "| probe", r["size"], "B", c,
              "window" if w else "no-window", "ok" if good else "MISMATCH")
    return 0 if ok else 1


def diff(target):
    import difflib
    data, text, ends = v.census.load_target()
    bodies = (HERE / "bodies.bin").read_bytes()
    r = {r["target"]: r for r in json.loads((HERE / "records.json").read_text())["rows"]}[target]
    a = int(target, 16)
    t = v.norm(v.insns(v.census.tbytes(data, text, a, ends[a]), 0), True)
    b = v.norm(v.insns(bodies[r["offset"]:r["offset"] + r["size"]], 0), True)
    print("\n".join(difflib.unified_diff(t, b, "target", "probe", n=1, lineterm="")))


if __name__ == "__main__":
    if "--diff" in sys.argv:
        diff(sys.argv[sys.argv.index("--diff") + 1])
        sys.exit(0)
    if "--key-u32" in sys.argv:
        key_u32()
        sys.exit(0)
    if "--build" in sys.argv:
        build()
    sys.exit(check())
