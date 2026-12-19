#!/usr/bin/env python3
"""Run the SetHardPolicy oracle replay on the model and on five model mutants; restore the file.

    CARGO_TARGET_DIR=work/target python3 -B research/work-items/RE-009-i3923-hard-policy-vote-115/model_mutants.py
"""
import os
import pathlib
import subprocess
import sys

SOURCE = pathlib.Path("src/exchange/src/hard_policy.rs")
ORDER = "    let q = number(action.q)?;\n    let i = number(action.i)?;\n"
MUTANTS = {
    "model": (ORDER, ORDER),
    "cap_one": ("pub const FRACTION_CAP: f64 = 0.7;", "pub const FRACTION_CAP: f64 = 1.0;"),
    "no_floor": ("let low = if 0.0 > fraction { 0.0 } else { fraction };", "let low = fraction;"),
    "second_clamped": ("(first, if second.is_finite() { second } else { 1.0 })", "(first, if second.is_finite() { second.clamp(0.0, FRACTION_CAP) } else { 1.0 })"),
    "limit_101": ("if text.len() > MAX_TEXT_LEN {", "if text.len() > MAX_TEXT_LEN + 1 {"),
    "i_first": (ORDER, "    let i = number(action.i)?;\n    let q = number(action.q)?;\n"),
}
ORIG = SOURCE.read_text()
for old, _ in MUTANTS.values():
    assert ORIG.count(old) == 1, old
CMD = ["cargo", "test", "--offline", "--manifest-path", "src/exchange/Cargo.toml", "--test", "hard_policy_emulated",
       "--", "hard_policy_matches_all_115_rows"]
ok = True
try:
    for name, (old, new) in MUTANTS.items():
        SOURCE.write_text(ORIG.replace(old, new))
        r = subprocess.run(CMD, capture_output=True, text=True,
                           env=dict(os.environ, CARGO_TARGET_DIR=os.environ.get("CARGO_TARGET_DIR", "work/target")))
        lines = [line for line in r.stdout.splitlines()
                 if line.startswith("test ") and not line.endswith("... ok") or line.startswith("test result")]
        print("== %s: exit %d" % (name, r.returncode))
        print("\n".join(lines))
        if (r.returncode == 0) != (name == "model"):
            ok = False
finally:
    SOURCE.write_text(ORIG)
print("RESULT", "ok" if ok else "FAIL")
sys.exit(0 if ok else 1)
