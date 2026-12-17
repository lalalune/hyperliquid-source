#!/usr/bin/env python3
"""Negative controls: rebuild a scratch copy with one change each and compare with node #115 0x57c4620.
Usage: controls.py SCRATCH_DIR. The packet sources are never modified. MIT."""
import os, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import match  # noqa: E402

CALL = "[self.prefix.clone(), Vec::new()].concat()"
CONTROLS = [
    ("unmodified", CALL, ""),
    ("with-capacity-extend", "let mut a = Vec::with_capacity(self.prefix.len());\n"
     "        a.extend_from_slice(&self.prefix);\n        [a, Vec::new()].concat()", ""),
    ("slice-to-vec", "[self.prefix.as_slice().to_vec(), Vec::new()].concat()", ""),
    ("codegen-units-1", CALL, "-C codegen-units=1"),
]


def main():
    scratch = os.path.abspath(sys.argv[1])
    ws, out = os.path.join(scratch, "ws"), os.path.join(scratch, "target")
    data = open(match.TARGET, "rb").read()
    text = next(s for s in match.sections(data) if s["name"] == ".text")
    name, pat, start, end = match.FUNCS[0]
    tgt = data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
    for cname, body, flags in CONTROLS:
        shutil.rmtree(ws, ignore_errors=True)
        shutil.copytree(HERE, ws, ignore=shutil.ignore_patterns("__pycache__", "*.bin", "*.json", "*.log"))
        p = os.path.join(ws, "src/main.rs")
        s = open(p).read()
        assert s.count(CALL) == 1
        open(p, "w").write(s.replace(CALL, body))
        deps = subprocess.run(["bash", os.path.join(ws, "build.sh"), out], check=True, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              env=dict(os.environ, EXTRA_RUSTFLAGS=flags)).stdout.strip()
        c = [(match.unmasked_equal(b, tgt, r), len(b)) for n, b, r in match.objects(deps) if pat in n]
        print("control %s: target %d B, rebuilt sizes %s, match %s"
              % (cname, len(tgt), sorted(set(x[1] for x in c)), any(x[0] for x in c)))


if __name__ == "__main__":
    main()
