#!/usr/bin/env python3
"""Negative controls: rebuild a scratch copy of the harness with one change each and compare every record.
Usage: controls.py SCRATCH_DIR. The packet sources are never modified; the scratch Cargo.toml points its
vendored crates at this checkout. MIT."""
import os, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import match  # noqa: E402

LIB = "l/src/lib.rs"
CONTROLS = [
    ("unmodified", []),
    ("codegen-units-16", [("Cargo.toml", "codegen-units = 6", "codegen-units = 16")]),
    ("no-function-pointer", [(LIB, "&& f(w).is_ok()", "&& serde_json::from_value::<Indexed<$v>>(w).is_ok()"),
                             (LIB, "    let f: fn(serde_json::Value) -> serde_json::Result<Indexed<$v>> = std::hint::black_box(<Indexed<$v> as Deserialize>::deserialize::<serde_json::Value>);\n", "")]),
    ("codegen-units-4", [("Cargo.toml", "codegen-units = 6", "codegen-units = 4")]),
]


def main():
    scratch = os.path.abspath(sys.argv[1])
    ws, out = os.path.join(scratch, "ws"), os.path.join(scratch, "target")
    data = open(match.TARGET, "rb").read()
    text = next(s for s in match.sections(data) if s["name"] == ".text")
    for cname, edits in CONTROLS:
        shutil.rmtree(ws, ignore_errors=True)
        shutil.copytree(os.path.join(HERE, "harness"), ws)
        shutil.copy(os.path.join(HERE, "build.sh"), os.path.join(scratch, "build.sh"))
        cfg = os.path.join(ws, "Cargo.toml")
        text_cfg = open(cfg).read().replace("../../../../", match.ROOT + "/")
        open(cfg, "w").write(text_cfg)
        for path, old, new in edits:
            p = os.path.join(ws, path)
            s = open(p).read()
            assert s.count(old) == 1, (cname, old)
            open(p, "w").write(s.replace(old, new))
        os.makedirs(os.path.join(scratch, "harness"), exist_ok=True)
        shutil.rmtree(os.path.join(scratch, "harness"))
        shutil.move(ws, os.path.join(scratch, "harness"))
        deps = subprocess.run(["bash", os.path.join(scratch, "build.sh"), out], capture_output=True, text=True)
        if deps.returncode:
            raise SystemExit(deps.stderr[-2000:])
        deps = deps.stdout.strip()
        objs = list(match.objects(deps))
        res = []
        for name, pat, start, end in match.FUNCS:
            tgt = data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
            cands = [o for o in objs if match.hit(o[0], pat)]
            res.append("%s %s/%d" % (hex(start), sorted(len(o[1]) for o in cands),
                                     sum(match.unmasked_equal(o[1], tgt, o[2]) for o in cands)))
        print("control %s: %s" % (cname, "; ".join(res)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
