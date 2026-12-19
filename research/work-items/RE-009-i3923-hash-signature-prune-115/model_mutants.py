#!/usr/bin/env python3
"""Run the digest_vote prune test on the model and on three model mutants; restore the file."""
import pathlib, subprocess, sys
F = pathlib.Path("src/action-dispatch/src/digest_vote.rs")
ORIG = F.read_text()
LINE = "            self.heights = self.heights.split_off(&cutoff);\n"
assert ORIG.count(LINE) == 1
MUTANTS = {
    "model": LINE,
    "inclusive_cutoff": "            self.heights = self.heights.split_off(&(cutoff + 1));\n",
    "selected_survive": "            self.heights.retain(|h, e| *h >= cutoff || e.selected.is_some());\n",
    "prune_schedule": LINE + "            self.selected_at = self.selected_at.split_off(&cutoff);\n",
}
CMD = ["cargo", "test", "--offline", "--manifest-path", "src/action-dispatch/Cargo.toml", "--lib", "digest_vote::tests::prune_matches_115_prune_bodies"]
ok = True
try:
    for name, text in MUTANTS.items():
        F.write_text(ORIG.replace(LINE, text))
        r = subprocess.run(CMD, capture_output=True, text=True, env=dict(__import__("os").environ, CARGO_TARGET_DIR="work/target"))
        tail = [l for l in r.stdout.splitlines() if l.startswith("test ") or "panicked" in l or l.startswith("test result")]
        tail += [l for l in r.stderr.splitlines() if "panicked" in l or l.strip().startswith("left") or l.strip().startswith("right")]
        print("== %s: exit %d" % (name, r.returncode))
        print("\n".join(tail))
        if (r.returncode == 0) != (name == "model"):
            ok = False
finally:
    F.write_text(ORIG)
print("RESULT", "ok" if ok else "FAIL")
sys.exit(0 if ok else 1)
