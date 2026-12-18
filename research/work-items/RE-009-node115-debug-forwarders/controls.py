#!/usr/bin/env python3
"""Negative controls: rebuild a scratch copy with one source edit each and compare every record of
match.py with node #115. Usage: controls.py SCRATCH_DIR. The packet sources are never modified. MIT."""
import os, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import match  # noqa: E402

CONTROLS = [
    ("unmodified", []),
    ("two-reference-date", [("date: &&&NaiveDate", "date: &&NaiveDate"), ("black_box(&&&d)", "black_box(&&d)")]),
    ("side-buy-sell", [("    Bid,\n    Ask,", "    Buy,\n    Sell,"), ("Side::Ask", "Side::Sell"), ("Side::Bid", "Side::Buy")]),
    ("side-by-value", [("format!(\"{:?}\", side)", "format!(\"{:?}\", *side)")]),
]


def main():
    scratch = os.path.abspath(sys.argv[1])
    ws, out = os.path.join(scratch, "ws"), os.path.join(scratch, "target")
    data = open(match.TARGET, "rb").read()
    text = next(s for s in match.sections(data) if s["name"] == ".text")
    for cname, edits in CONTROLS:
        shutil.rmtree(ws, ignore_errors=True)
        shutil.copytree(HERE, ws, ignore=shutil.ignore_patterns("__pycache__", "*.bin", "*.json", "*.log"))
        p = os.path.join(ws, "src/main.rs")
        s = open(p).read()
        for a, b in edits:
            assert s.count(a) == 1, a
            s = s.replace(a, b)
        open(p, "w").write(s)
        toml = os.path.join(ws, "Cargo.toml")
        manifest = open(toml).read().replace("../../../", match.ROOT + "/")
        open(toml, "w").write(manifest)
        deps = subprocess.run(["bash", os.path.join(ws, "build.sh"), out], check=True, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.strip()
        objs = list(match.objects(deps))
        for name, pat, start, end in match.FUNCS[:2]:
            tgt = data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
            hit = any(match.unmasked_equal(b, tgt, r) for n, b, r in objs if pat in n)
            print("control %s: %s %#x match %s" % (cname, name, start, hit))


if __name__ == "__main__":
    main()
