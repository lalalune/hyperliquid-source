#!/usr/bin/env python3
"""Negative controls: rebuild with one change each to harness/src/lib.rs and compare with node #115
0x15a02d0. Usage: controls.py SCRATCH_DIR. The packet sources are never modified. MIT."""
import os, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import match  # noqa: E402

CONTROLS = [
    ("unmodified", []),
    ("no-set-host", [("            .set_host(true)\n", "")]),
    ("no-pool-idle-timeout", [("            .pool_idle_timeout(None)\n", "")]),
    ("no-https-only", [("        https.https_only(false);\n", "")]),
]


def main():
    scratch = os.path.abspath(sys.argv[1])
    src, out = os.path.join(scratch, "src"), os.path.join(scratch, "target")
    data = open(match.TARGET, "rb").read()
    text = next(s for s in match.sections(data) if s["name"] == ".text")
    name, pat, start, end = match.FUNCS[0]
    tgt = data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
    for cname, edits in CONTROLS:
        shutil.rmtree(src, ignore_errors=True)
        shutil.copytree(os.path.join(HERE, "harness", "src"), src)
        p = os.path.join(src, "lib.rs")
        s = open(p).read()
        for old, new in edits:
            assert s.count(old) == 1, (cname, old)
            s = s.replace(old, new)
        open(p, "w").write(s)
        deps = subprocess.run(["bash", os.path.join(HERE, "build.sh"), out], check=True, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              env=dict(os.environ, HARNESS_SRC=src)).stdout.strip()
        c = [(match.unmasked_equal(b, tgt, r), len(b)) for n, b, r in match.objects(deps) if pat in n]
        print("control %s: target %d B, rebuilt sizes %s, match %s"
              % (cname, len(tgt), sorted(set(x[1] for x in c)), any(x[0] for x in c)))


if __name__ == "__main__":
    main()
