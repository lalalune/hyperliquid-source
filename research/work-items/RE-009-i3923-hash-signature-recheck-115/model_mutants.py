#!/usr/bin/env python3
"""Run the node115-abci recheck tests on the model and on four model mutants; restore the file.

    CARGO_TARGET_DIR=work/target python3 -B research/work-items/RE-009-i3923-hash-signature-recheck-115/model_mutants.py
"""
import os
import pathlib
import subprocess
import sys

F = pathlib.Path("src/node115-abci/src/hash_signature_tracker.rs")
ORIG = F.read_text()
PRUNE = "        self.handoff.heights.retain(|&h, _| h >= cutoff);\n    }\n"
SKIP = "            if entry.selected.is_some() {\n                continue;\n            }\n"
ORDER = "                .candidates\n                .iter()\n                .find("
SEAL = "        if seal_target == Some(height) {\n"
MUTANTS = {
    "model": (PRUNE, PRUNE),
    "prune_schedule": (PRUNE, "        self.handoff.heights.retain(|&h, _| h >= cutoff);\n"
                              "        self.pending_heights.retain(|&h| h >= cutoff);\n    }\n"),
    "recheck_selected": (SKIP, ""),
    "last_digest_first": (ORDER, "                .candidates\n                .iter()\n                .rev()\n                .find("),
    "seal_on_watermark": (SEAL, "        if seal_target == Some(self.max_watermark) {\n"),
}
for old, _ in MUTANTS.values():
    assert ORIG.count(old) == 1, old
CMD = ["cargo", "test", "--offline", "--manifest-path", "src/node115-abci/Cargo.toml",
       "--test", "recheck_115", "--test", "checkpoint_execution", "--no-fail-fast"]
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
