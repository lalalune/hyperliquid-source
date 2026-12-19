#!/usr/bin/env python3
"""Run the bridge deposit-recheck replay on the model and on five model mutants; restore the files.

    CARGO_TARGET_DIR=work/target python3 -B research/work-items/RE-009-i3923-deposit-recheck-credit-115/model_mutants.py
"""
import os
import pathlib
import subprocess
import sys

VOTES = pathlib.Path("src/bridge/src/deposit_votes.rs")
MACHINE = pathlib.Path("src/bridge/src/machine.rs")
SKIP = "            if entry.decided.is_some() {\n                continue;\n            }\n            let agreed"
FIND = "let agreed = entry.votes.iter().find("
MARK = "                entry.decided = Some(report.clone());\n                decided.push"
STORE = "        self.eth_id_to_deposit_votes.member_fraction = fraction;\n        let decided"
FINISH = "                let credited = self.finish_deposit(event, &payload, now);\n                (event"
MUTANTS = {
    "model": (VOTES, MARK, MARK),
    "decided_deposits_rescanned": (VOTES, SKIP, "            let agreed"),
    "last_agreed_report": (VOTES, FIND, "let agreed = entry.votes.iter().rev().find("),
    "deposit_not_marked": (VOTES, MARK, "                decided.push"),
    "fraction_not_stored": (MACHINE, STORE, "        let decided"),
    "not_finished": (MACHINE, FINISH, "                let credited = payload.usd >= 5_000_000;\n                (event"),
}
ORIG = {path: path.read_text() for path in (VOTES, MACHINE)}
for path, old, _ in MUTANTS.values():
    assert ORIG[path].count(old) == 1, old
CMD = ["cargo", "test", "--offline", "--manifest-path", "src/bridge/Cargo.toml",
       "--test", "deposit_recheck_emulated", "--test", "deposit_votes_emulated", "--no-fail-fast"]
ok = True
try:
    for name, (path, old, new) in MUTANTS.items():
        path.write_text(ORIG[path].replace(old, new))
        r = subprocess.run(CMD, capture_output=True, text=True,
                           env=dict(os.environ, CARGO_TARGET_DIR=os.environ.get("CARGO_TARGET_DIR", "work/target")))
        lines = [line for line in r.stdout.splitlines()
                 if line.startswith("test ") and not line.endswith("... ok") or line.startswith("test result")]
        print("== %s: exit %d" % (name, r.returncode))
        print("\n".join(lines))
        if (r.returncode == 0) != (name == "model"):
            ok = False
        path.write_text(ORIG[path])
finally:
    for path, text in ORIG.items():
        path.write_text(text)
print("RESULT", "ok" if ok else "FAIL")
sys.exit(0 if ok else 1)
