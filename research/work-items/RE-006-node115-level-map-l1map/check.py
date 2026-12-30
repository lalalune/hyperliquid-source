"""MIT. RE-006 level map probe: compare L1Map<i64, Level> bodies with the node #115 level-map callees.

  python3 research/work-items/RE-006-node115-level-map-l1map/check.py           static: bodies.bin vs target
  python3 research/work-items/RE-006-node115-level-map-l1map/check.py --build   rebuild both probes (cargo +1.95.0)
                                                                                and rewrite bodies*.bin + records*.json
Probe 'base' builds src/node115-base l1_map.rs; probe 'variant' builds variant/mymap.rs (VacantEntry::Small
declares key before idx).
  python3 research/work-items/RE-006-node115-level-map-l1map/check.py --diff variant 0x4dc42f0   structural diff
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
spec = importlib.util.spec_from_file_location(
    "lc", ROOT / "research/work-items/RE-006-node115-link-cgu-a-twins/verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

TARGETS = {
    "0x4dc42f0": ("L1Map<i64, Level>::entry", "5entry17"),
    "0x4da5f90": ("Entry<i64, Level>::or_default", "10or_default17"),
}


def compare(tgt, body):
    return {
        "exact_normalized_diff_lines": v.ndiff(v.norm(v.insns(tgt, 0), False), v.norm(v.insns(body, 0), False)),
        "structural_diff_lines": v.ndiff(v.norm(v.insns(tgt, 0), True), v.norm(v.insns(body, 0), True)),
    }


PROBES = {"base": (HERE, "l1_map", ""), "variant": (HERE / "variant", "mymap", "-variant")}


def build(name):
    crate, modtag, suffix = PROBES[name]
    out = tempfile.mkdtemp(prefix="re006-lvmap-")
    env = dict(os.environ, CARGO_TARGET_DIR=out)
    subprocess.run(["cargo", "+1.95.0", "rustc", "--bin", "map-probe", "--release", "--locked", "--",
                    "--emit=obj,link", "-C", "save-temps"], cwd=crate, env=env, check=True,
                   capture_output=True)
    data, text, ends = v.census.load_target()
    bodies, rows = bytearray(), []
    for key, (label, pat) in TARGETS.items():
        a = int(key, 16)
        tgt = v.census.tbytes(data, text, a, ends[a])
        best = None
        for p in sorted(glob.glob(out + "/release/deps/*.rcgu.o")):
            raw = open(p, "rb").read()
            if raw[:4] != b"\x7fELF":
                continue
            for syms, body, rels in v.census.object_functions(raw):
                if any(pat in s and modtag in s for s in syms):
                    c = compare(tgt, body)
                    if best is None or c["structural_diff_lines"] < best[0]["structural_diff_lines"]:
                        best = (c, body, sorted(syms)[0])
        c, body, sym = best
        rows.append(dict(target=key, target_size=len(tgt), label=label, symbol=sym, offset=len(bodies),
                         size=len(body), body_sha256=hashlib.sha256(body).hexdigest(),
                         target_sha256=hashlib.sha256(tgt).hexdigest(), **c))
        bodies += body
    (HERE / f"bodies{suffix}.bin").write_bytes(bodies)
    (HERE / f"records{suffix}.json").write_text(json.dumps({"rows": rows}, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def check(name):
    suffix = PROBES[name][2]
    data, text, ends = v.census.load_target()
    bodies = (HERE / f"bodies{suffix}.bin").read_bytes()
    rows = json.loads((HERE / f"records{suffix}.json").read_text(encoding="utf-8"))["rows"]
    ok = True
    for r in rows:
        a = int(r["target"], 16)
        tgt = v.census.tbytes(data, text, a, ends[a])
        body = bodies[r["offset"]:r["offset"] + r["size"]]
        c = compare(tgt, body)
        good = (hashlib.sha256(body).hexdigest() == r["body_sha256"]
                and hashlib.sha256(tgt).hexdigest() == r["target_sha256"]
                and all(c[k] == r[k] for k in c))
        ok &= good
        print(name, r["target"], r["target_size"], r["label"], "probe", r["size"], "B", c, "ok" if good else "MISMATCH")
    return 0 if ok else 1


def diff(name, target):
    import difflib
    suffix = PROBES[name][2]
    data, text, ends = v.census.load_target()
    bodies = (HERE / f"bodies{suffix}.bin").read_bytes()
    r = {r["target"]: r for r in json.loads((HERE / f"records{suffix}.json").read_text(encoding="utf-8"))["rows"]}[target]
    a = int(target, 16)
    t = v.norm(v.insns(v.census.tbytes(data, text, a, ends[a]), 0), True)
    b = v.norm(v.insns(bodies[r["offset"]:r["offset"] + r["size"]], 0), True)
    print("\n".join(difflib.unified_diff(t, b, "target", name, n=1, lineterm="")))


if __name__ == "__main__":
    if "--diff" in sys.argv:
        i = sys.argv.index("--diff")
        diff(sys.argv[i + 1], sys.argv[i + 2])
        sys.exit(0)
    if "--build" in sys.argv:
        for n in PROBES:
            build(n)
    sys.exit(max(check(n) for n in PROBES))
