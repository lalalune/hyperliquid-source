#!/usr/bin/env python3
"""Run the node115-abci vote-round test on the model and on five model mutants; restore the file.

    CARGO_TARGET_DIR=work/target python3 -B research/work-items/RE-009-i3923-vote-round-quorum-scan-115/model_mutants.py
"""
import os
import pathlib
import subprocess
import sys

F = pathlib.Path("src/node115-abci/src/vote_rounds.rs")
ORIG = F.read_text(encoding="utf-8")
SKIP = "        if entry.selected.is_some() {\n            continue;\n        }\n"
TOTAL = "    let total = validators.len() as u64;\n"
FIND = "            .iter()\n            .find("
MARK = "            entry.selected = Some(*digest);\n"
GATE = "supports(weights, &c.keys32, fraction, validators, total, &c.keys20)"
MUTANTS = {
    "model": (MARK, MARK),
    "decided_rounds_rescanned": (SKIP, ""),
    "total_plus_one": (TOTAL, "    let total = validators.len() as u64 + 1;\n"),
    "last_supported_candidate": (FIND, "            .iter()\n            .rev()\n            .find("),
    "round_not_marked": (MARK, ""),
    "zero_fraction_not_bypassed": (GATE, "supports(weights, &c.keys32, if fraction == 0.0 { f64::MIN_POSITIVE } else { fraction }, "
                                         "validators, total, &c.keys20)"),
}
for old, _ in MUTANTS.values():
    assert ORIG.count(old) == 1, old
CMD = ["cargo", "test", "--offline", "--manifest-path", "src/node115-abci/Cargo.toml",
       "--test", "vote_round_scan_115", "--no-fail-fast"]
ok = True
try:
    for name, (old, new) in MUTANTS.items():
        F.write_text(ORIG.replace(old, new), encoding="utf-8")
        r = subprocess.run(CMD, capture_output=True, text=True,
                           env=dict(os.environ, CARGO_TARGET_DIR=os.environ.get("CARGO_TARGET_DIR", "work/target")))
        lines = [l for l in r.stdout.splitlines() if l.startswith("test ") and not l.endswith("... ok")
                 or l.startswith("test result")]
        print("== %s: exit %d" % (name, r.returncode))
        print("\n".join(lines))
        if (r.returncode == 0) != (name == "model"):
            ok = False
finally:
    F.write_text(ORIG, encoding="utf-8")
print("RESULT", "ok" if ok else "FAIL")
sys.exit(0 if ok else 1)
