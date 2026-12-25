#!/usr/bin/env python3
"""Run the action-dispatch selector-1 test on the model and on six model mutants; restore the file.

    CARGO_TARGET_DIR=work/target python3 -B research/work-items/RE-009-i3923-l1-vote-recheck-115/model_mutants.py
"""
import os
import pathlib
import subprocess
import sys

F = pathlib.Path("src/action-dispatch/src/l1_vote_recheck.rs")
ORIG = F.read_text()
SKIP = "        if entry.finished || expired(now, entry.expires) {\n"
CMP = "    (now.days, now.secs, now.nanos) > (expires.days, expires.secs, expires.nanos)\n"
PENDING = "        if round.pending\n"
STORE = "        entry.signer_fraction = q;\n"
GATE = "    if !enabled {\n        return Vec::new();\n    }\n"
CLOSE = "            round.pending = false;\n"
MUTANTS = {
    "model": (STORE, STORE),
    "finished_not_skipped": (SKIP, "        if expired(now, entry.expires) {\n"),
    "expiry_inclusive": (CMP, "    (now.days, now.secs, now.nanos) >= (expires.days, expires.secs, expires.nanos)\n"),
    "closed_rounds_rescanned": (PENDING, "        if true\n"),
    "q_not_stored": (STORE, "        let _ = q;\n"),
    "enabled_ignored": (GATE, ""),
    "round_left_pending": (CLOSE, ""),
}
for old, _ in MUTANTS.values():
    assert ORIG.count(old) == 1, old
CMD = ["cargo", "test", "--offline", "--manifest-path", "src/action-dispatch/Cargo.toml",
       "--test", "l1_vote_recheck_115", "--no-fail-fast"]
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
