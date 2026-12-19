#!/usr/bin/env python3
"""Run the node115-abci threshold tests on the model and on four model mutants; restore the file.

    CARGO_TARGET_DIR=work/target python3 -B research/work-items/RE-009-i3923-hash-signature-threshold-dispatch-115/model_mutants.py
"""
import os
import pathlib
import subprocess
import sys

F = pathlib.Path("src/node115-abci/src/hash_signature_tracker.rs")
ORIG = F.read_text()
STORED = "            fraction_20: self.count_fraction,\n"
FLOOR = "        let floored = if 0.0 > count_fraction {\n"
NONFINITE = "    } else {\n        1.0\n    };\n"
SECOND = "    (fraction, if second.is_finite() { second } else { 1.0 })\n"
MUTANTS = {
    "model": (STORED, STORED),
    "stale_fraction": (STORED, "            fraction_20: support.fraction_20,\n"),
    "negative_zero_to_zero": (FLOOR, "        let floored = if 0.0 >= count_fraction {\n"),
    "nonfinite_to_cap": (NONFINITE, "    } else {\n        0.7\n    };\n"),
    "second_not_defaulted": (SECOND, "    (fraction, second)\n"),
}
for old, _ in MUTANTS.values():
    assert ORIG.count(old) == 1, old
CMD = ["cargo", "test", "--offline", "--manifest-path", "src/node115-abci/Cargo.toml",
       "--test", "threshold_dispatch_115", "--no-fail-fast"]
ok = True
try:
    for name, (old, new) in MUTANTS.items():
        F.write_text(ORIG.replace(old, new))
        r = subprocess.run(CMD, capture_output=True, text=True,
                           env=dict(os.environ, CARGO_TARGET_DIR=os.environ.get("CARGO_TARGET_DIR", "work/target")))
        lines = [l for l in r.stdout.splitlines() if l.startswith("test ") and not l.endswith("... ok")
                 or l.startswith("test result")]
        print("== %s: exit %d" % (name, r.returncode))
        print("\n".join(lines))
        if (r.returncode == 0) != (name == "model"):
            ok = False
finally:
    F.write_text(ORIG)
print("RESULT", "ok" if ok else "FAIL")
sys.exit(0 if ok else 1)
