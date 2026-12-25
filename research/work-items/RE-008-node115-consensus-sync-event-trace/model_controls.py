#!/usr/bin/env python3
"""Corrupt the Rust model, one edit at a time, and require the replay of trace.tsv to fail.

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
EVENT, REQUEST, ADD_TX, COMMIT, VOTING = (
    CRATE / "src" / name for name in ("voting/event.rs", "voting/request.rs", "voting/add_tx.rs", "voting/commit_step.rs", "voting.rs"))
EDITS = (
    ("known_block_drops_transactions", EVENT, "            if known\n                || view", "            if known && item.transactions.is_empty()\n                || view"),
    ("stale_block_kept", EVENT, "|| view.block_round() >= self.committed_round\n", "|| true\n"),
    ("reply_blocks_unverified", EVENT, ".is_ok()\n            {", ".is_ok() || true\n            {"),
    ("partial_at_equal_round", EVENT, "round > after_round)", "round >= after_round)"),
    ("large_reply_limit", EVENT, "kept.len() >= 200", "kept.len() > 200"),
    ("empty_reply_forgets_request", EVENT, "complete(book, until_hash, clock); // 0x2e0b157", "book.remove(&until_hash);"),
    ("answered_request_kept", EVENT, "            book.remove(&until_hash);\n", ""),
    ("transactions_at_committed_round", EVENT, "block.block_round > self.committed_round;", "block.block_round >= self.committed_round;"),
    ("no_proposal_after_transaction", EVENT, "(EventOutcome::Transaction(admitted), true)", "(EventOutcome::Transaction(admitted), false)"),
    ("proposal_request_dropped", EVENT, "if let ProposalStep::RequestAncestor { hash, argument } = &proposal {",
     "if let (false, ProposalStep::RequestAncestor { hash, argument }) = (true, &proposal) {"),
    ("timers_sweep", EVENT, "let swept = if is_timer {", "let swept = if is_timer && false {"),
    ("retry_delay", REQUEST, "|last| deadline(last, 1);", "|last| deadline(last, 2);"),
    ("request_lifetime", REQUEST, "deadline(entry.requested_at, 30)", "deadline(entry.requested_at, 31)"),
    ("supplied_transaction_already_committed", ADD_TX, " || self.excluded_batches.contains(&tx_hash) {\n            return false;", " {\n            return false;"),
    ("supplied_transaction_too_long", ADD_TX, "if size > MAX_TX_BYTES {", "if size > MAX_TX_BYTES + 1 {"),
    ("second_map_copy_kept", COMMIT, "            self.fallback_tx_sizes.remove(tx);\n            if self.excluded",
     "            if self.excluded"),
    ("branch_off_the_committed_round", COMMIT, "if self.zero_hash_round == self.committed_round {", "if true {"),
    ("batch_request_reason", COMMIT, "Some((*block, 1))", "Some((*block, 2))"),
    ("vote_request_dropped", VOTING, "if let Some((hash, reason)) = asked {", "if let Some((hash, reason)) = asked.filter(|_| false) {"),
)


def replay(target):
    env = dict(os.environ, CARGO_TARGET_DIR=target, CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0",
               CARGO_PROFILE_TEST_DEBUG="0")
    run = subprocess.run(["cargo", "test", "--offline", "--locked", "-j", "4", "--test", "event_trace",
                          "target_sync_event_trace_matches"], cwd=CRATE, env=env, text=True, capture_output=True)
    text = run.stdout + run.stderr
    if run.returncode == 0:
        return "pass"
    if "error: could not compile" in text or "test result: FAILED" not in text:
        raise SystemExit(text[-3000:])
    found = re.search(r"failed: event (\d+ \S+ \S+ \S+).*: (\w+)$", text, re.M)
    return f"{found[1]}: {found[2]}" if found else "FAILED"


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
            print(f"{name}: not detected")
    text = "edit\tfirst_failure\n" + "".join("\t".join(row) + "\n" for row in rows)
    out = HERE / "model-controls.tsv"
    if "--write" in sys.argv:
        out.write_text(text, encoding="utf-8")
    print(text, end="")
    print("OK" if out.read_text(encoding="utf-8") == text and text.count("\tpass") == 1 else "MISMATCH")


if __name__ == "__main__":
    main()
