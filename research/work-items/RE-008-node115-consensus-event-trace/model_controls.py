#!/usr/bin/env python3
"""Corrupt the Rust event handler, one edit at a time, and require the trace replay to fail.

Edits the working tree and restores it. The first run, without an edit, must pass.
Usage: model_controls.py CARGO_TARGET_DIR [--write]
"""
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CRATE = HERE.parents[2] / "src/node115-consensus"
EVENT, VOTING = CRATE / "src/voting/event.rs", CRATE / "src/voting.rs"
REGISTER, ROUNDS = CRATE / "src/voting/register.rs", CRATE / "src/round_progression.rs"
EDITS = (
    ("no_early_refusal", EVENT, "if let Some(refused) = self.registration_refusal(&hash, view.block_round()) {",
     "if let Some(refused) = self.registration_refusal(&hash, view.block_round()).filter(|_| false) {"),
    ("certified_conflict", REGISTER, "(round <= self.committed_round || !certified)", "(round <= self.committed_round || !certified || true)"),
    ("block_signer_round", EVENT, "(*seen).max(rounds.round.min(view.block_round()))", "(*seen).max(view.block_round() - 1)"),
    ("no_proposal_after_block", EVENT, "(EventOutcome::Block(receipt), true)", "(EventOutcome::Block(receipt), false)"),
    ("no_proposal_after_vote", EVENT, "(EventOutcome::Vote(result), advanced)", "(EventOutcome::Vote(result), advanced && false)"),
    ("no_proposal_after_tc", EVENT, "(EventOutcome::TimeoutCertificate(result), advanced)",
     "(EventOutcome::TimeoutCertificate(result), advanced && false)"),
    ("no_carried_qc", EVENT, "if input.timeout_round == rounds.round || highest", "if true || highest"),
    ("carried_qc_equal", EVENT, "|round| qc.f30 <= round)", "|round| qc.f30 < round)"),
    ("carried_qc_unverified", EVENT, "if decision.tag() == Some(TAG_CONTINUE) {", "if true {"),
    ("other_round_handled", EVENT, "let handled = if input.timeout_round == rounds.round {", "let handled = if true {"),
    ("tc_equal_round", EVENT, "if tc.round < rounds.round {", "if tc.round <= rounds.round {"),
    ("tc_high_qc_skipped", EVENT, "let qc = self.process_certificate(rounds, env.proposers, tc.high_qc.clone());",
     "let old = self.highest_certificate().unwrap().clone();\n        let qc = self.process_certificate(rounds, env.proposers, old);"),
    ("tc_not_kept", EVENT, "advance_round(rounds, round, Some(built), env.proposers)", "advance_round(rounds, round, Some(built).filter(|_| false), env.proposers)"),
    ("leader_flag", VOTING, "rounds.secondary_timeout_flag = true; // 0x2e09adb", "rounds.secondary_timeout_flag = false; // 0x2e09adb"),
    ("proposed_round", VOTING, "*last_proposed_round = current_round;", ""),
    ("repeat_timeout", ROUNDS, "if tick.exceeds_initial_threshold {", "if false {"),
)


def replay(target):
    env = dict(os.environ, CARGO_TARGET_DIR=target, CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0",
               CARGO_PROFILE_TEST_DEBUG="0")
    run = subprocess.run(["cargo", "test", "--offline", "--locked", "-j", "4", "--test", "event_trace",
                          "target_event_trace_matches"], cwd=CRATE, env=env, text=True, capture_output=True)
    text = run.stdout + run.stderr
    if run.returncode == 0:
        return "pass"
    if "error: could not compile" in text or "test result: FAILED" not in text:
        raise SystemExit(text[-3000:])
    found = re.search(r"failed: event \d+ (.*)$", text, re.M)
    return found[1] if found else "FAILED"


def main():
    target = str(Path(sys.argv[1]).resolve())
    rows = [("baseline", replay(target))]
    if rows[0][1] != "pass":
        raise SystemExit("the unmodified model fails")
    for name, path, old, new in EDITS:
        source = path.read_text(encoding="utf-8")
        if source.count(old) != 1:
            raise SystemExit(f"{name}: {source.count(old)} matches")
        try:
            path.write_text(source.replace(old, new), encoding="utf-8")
            rows.append((name, replay(target)))
        finally:
            path.write_text(source, encoding="utf-8")
        if rows[-1][1] == "pass":
            raise SystemExit(f"{name}: not detected")
    text = "edit\tfirst_failure\n" + "".join("\t".join(row) + "\n" for row in rows)
    out = HERE / "model-controls.tsv"
    if "--write" in sys.argv:
        out.write_text(text, encoding="utf-8")
    print(text, end="")
    print("OK" if out.read_text(encoding="utf-8") == text else "MISMATCH")


if __name__ == "__main__":
    main()
