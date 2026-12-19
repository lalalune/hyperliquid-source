#!/usr/bin/env python3
"""Negative controls: rebuild a scratch copy of the harness with one change each and compare every record.
Usage: controls.py SCRATCH_DIR. The packet sources are never modified. MIT."""
import os, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import match  # noqa: E402

CONTROLS = [
    ("unmodified", []),
    ("early-return-clone", [("src/main.rs", '        let mut out = String::new();\n        if asset / 10000 == t.index {\n            if let Some(e) = t.entries.get((asset % 10000) as usize) {\n                out = e.name.clone();\n            }\n        }\n        out\n', '        if asset / 10000 == t.index {\n            if let Some(e) = t.entries.get((asset % 10000) as usize) {\n                return e.name.clone();\n            }\n        }\n        String::new()\n')]),
    ("not-address-taken", [("src/main.rs", "    let f: fn(u64, &AssetNames) -> String = black_box(AssetNames::name_of as fn(u64, &AssetNames) -> String);\n    let a = f(black_box(10000), t);\n", "    let a = AssetNames::name_of(black_box(10000), t);\n")]),
]


def main():
    scratch = os.path.abspath(sys.argv[1])
    ws, out = os.path.join(scratch, "ws"), os.path.join(scratch, "target")
    data = open(match.TARGET, "rb").read()
    text = next(s for s in match.sections(data) if s["name"] == ".text")
    for cname, edits in CONTROLS:
        shutil.rmtree(ws, ignore_errors=True)
        os.makedirs(os.path.join(ws, "src"))
        for f in ("build.sh", "Cargo.lock", "Cargo.toml", "src/main.rs"):
            shutil.copy(os.path.join(HERE, f), os.path.join(ws, f))
        for path, old, new in edits:
            p = os.path.join(ws, path)
            s = open(p).read()
            assert s.count(old) == 1, (cname, old)
            open(p, "w").write(s.replace(old, new))
        deps = subprocess.run(["bash", os.path.join(ws, "build.sh"), out], capture_output=True, text=True)
        if deps.returncode:
            raise SystemExit(deps.stderr[-2000:])
        deps = deps.stdout.strip()
        objs = list(match.objects(deps))
        res = []
        for name, pat, start, end in match.FUNCS:
            tgt = data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
            cands = [o for o in objs if "10AssetNames7name_of" in o[0]]
            res.append("%s %s/%d" % (hex(start), sorted(len(o[1]) for o in cands),
                                     sum(match.unmasked_equal(o[1], tgt, o[2]) for o in cands)))
        print("control %s: %s" % (cname, "; ".join(res)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
