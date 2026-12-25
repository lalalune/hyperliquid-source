#!/usr/bin/env python3
"""controls.py DIR: rebuild two controls of plan.json and print the size of every DayHistory serialize body.

bare-u64: s and i are plain u64 fields (no newtype).  no-f64-hint: rmp write_f64 without the inline(always) hint.
Each control changes one patch of a plan copy (DIR/<control>.plan.json) and builds it with build.sh into DIR/<control>.
"""
import json, os, subprocess, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
out = Path(sys.argv[1]).resolve()
plan = json.loads((HERE / "plan.json").read_text())
for name in ("bare-u64", "no-f64-hint"):
    p = json.loads(json.dumps(plan))
    b = p["builds"][0]
    if name == "bare-u64":
        x = [q for q in b["patch"] if "DayHistory {" in q["new"]][0]
        x["new"] = x["new"].replace("{ s: Wd, r: f64, i: Wd, a: bool }", "{ s: u64, r: f64, i: u64, a: bool }")
    else:
        b["patch"] = [q for q in b["patch"] if not q["file"].startswith("rmp-0.8.14/")]
    out.mkdir(parents=True, exist_ok=True)
    tmp = out / (name + ".plan.json")
    tmp.write_text(json.dumps(p))
    sub = subprocess.run(["bash", str(HERE / "build.sh"), str(out / name)], capture_output=True, text=True,
                         env=dict(os.environ, PLAN=str(tmp)))
    if sub.returncode:
        sys.exit(sub.stderr[-2000:])
    import census
    sizes = sorted({len(fn[1]) for o in census.objects(sub.stdout.strip(), "app") for fn in census.base.Obj(o).funcs
                    if "DayHistory" in fn[0] and "serialize" in fn[0] and len(fn[1]) > 300})
    print(name, "DayHistory serialize bodies over 300 bytes:", sizes, "(target 0x3c46f60 is 475)")
