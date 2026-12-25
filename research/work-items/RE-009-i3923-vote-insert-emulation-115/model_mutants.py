#!/usr/bin/env python3
"""Run the two Rust tests of this packet on the models and on model mutants; restore the files.

    CARGO_TARGET_DIR=work/target python3 -B research/work-items/RE-009-i3923-vote-insert-emulation-115/model_mutants.py
"""
import os
import pathlib
import subprocess
import sys

ABCI = pathlib.Path("src/node115-abci/src/hash_signature_tracker.rs")
VOTE = pathlib.Path("src/action-dispatch/src/digest_vote.rs")
TESTS = {
    ABCI: ["src/node115-abci/Cargo.toml", "--test", "vote_insert_115"],
    VOTE: ["src/action-dispatch/Cargo.toml", "--lib", "repeated_vote_replaces_signatures_like_the_115_insert_body"],
}
KEY = "            vote.voter_32.map(|(k, e)| (Voter::Key32(k), e)),\n"
ADDRESS = "            vote.voter_20.map(|(k, e)| (Voter::Key20(k), e)),\n"
DECISION = "            let decision = admission_for(&self.snapshot, vote.height, vote.digest, voter, eligible);\n"
MUTANTS = [
    ("address_first", ABCI, KEY + ADDRESS, ADDRESS + KEY),
    ("eligibility_ignored", ABCI, DECISION, DECISION.replace("voter, eligible)", "voter, true)")),
    ("selected_not_checked_before", ABCI, "            let before = if entry.selected.is_some() {\n                true\n",
     "            let before = if entry.selected.is_some() {\n                false\n"),
    ("only_new_candidates_admitted", ABCI, "Admission::ExistingCandidate | Admission::AdmitNew { .. }", "Admission::AdmitNew { .. }"),
    ("keep_old_key_signature", VOTE, "signatures.by_key.insert(k, *vote.signature);",
     "signatures.by_key.entry(k).or_insert(*vote.signature);"),
    ("keep_old_address_signature", VOTE, "signatures.by_address.insert(a, *vote.signature);",
     "signatures.by_address.entry(a).or_insert(*vote.signature);"),
]
ok = True


def run(name, path, expect):
    global ok
    r = subprocess.run(["cargo", "test", "-j", "4", "--offline", "--locked", "--manifest-path"] + TESTS[path],
                       capture_output=True, text=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=os.environ.get("CARGO_TARGET_DIR", "work/target")))
    ran = [l for l in r.stdout.splitlines() if l.startswith("test ")]
    print("== %s: exit %d" % (name, r.returncode))
    print("\n".join(ran) if ran else r.stderr[-1500:])
    # A mutant must fail in a test that ran, not in the build.
    if (r.returncode == 0) != expect or not any(l.startswith("test result") for l in ran):
        ok = False


for path in TESTS:
    run("model %s" % path, path, True)
for name, path, old, new in MUTANTS:
    text = path.read_text()
    assert text.count(old) == 1, (name, text.count(old))
    try:
        path.write_text(text.replace(old, new))
        run(name, path, False)
    finally:
        path.write_text(text)
print("RESULT", "ok" if ok else "FAIL")
sys.exit(0 if ok else 1)
