"""MIT. RE-006 level map probe: compare L1Map<i64, Level> bodies with the node #115 level-map callees.

  python3 research/work-items/RE-006-node115-level-map-l1map/check.py           static: bodies.bin vs target
  python3 research/work-items/RE-006-node115-level-map-l1map/check.py --build   rebuild the probe (cargo +1.95.0)
                                                                                and rewrite bodies.bin + records.json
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


def build():
    out = tempfile.mkdtemp(prefix="re006-lvmap-")
    env = dict(os.environ, CARGO_TARGET_DIR=out)
    subprocess.run(["cargo", "+1.95.0", "rustc", "--bin", "map-probe", "--release", "--locked", "--",
                    "--emit=obj,link", "-C", "save-temps"], cwd=HERE, env=env, check=True,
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
                if any(pat in s and "l1_map" in s for s in syms):
                    c = compare(tgt, body)
                    if best is None or c["structural_diff_lines"] < best[0]["structural_diff_lines"]:
                        best = (c, body, sorted(syms)[0])
        c, body, sym = best
        rows.append(dict(target=key, target_size=len(tgt), label=label, symbol=sym, offset=len(bodies),
                         size=len(body), body_sha256=hashlib.sha256(body).hexdigest(),
                         target_sha256=hashlib.sha256(tgt).hexdigest(), **c))
        bodies += body
    (HERE / "bodies.bin").write_bytes(bodies)
    (HERE / "records.json").write_text(json.dumps({"rows": rows}, indent=1, sort_keys=True) + "\n")


def check():
    data, text, ends = v.census.load_target()
    bodies = (HERE / "bodies.bin").read_bytes()
    rows = json.loads((HERE / "records.json").read_text())["rows"]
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
        print(r["target"], r["target_size"], r["label"], "probe", r["size"], "B", c, "ok" if good else "MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    if "--build" in sys.argv:
        build()
    sys.exit(check())
