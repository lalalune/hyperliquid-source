#!/usr/bin/env python3
"""Break the Rust deposit vote one rule at a time; tests/deposit_votes_emulated.rs must fail each time.

Dropping only the `entry.decided.is_some()` test is not listed: a decided deposit is always finished, and the result
for a finished one is ignored. Run from the repository root. The sources are restored afterwards.
"""
from pathlib import Path
import subprocess
import sys

VOTES, MACHINE = Path("src/bridge/src/deposit_votes.rs"), Path("src/bridge/src/machine.rs")
MUTANTS = [
    (VOTES, "voted as f64 > fraction", "voted as f64 >= fraction"),
    (VOTES, "    if fraction == 0.0 {\n        return true;\n    }\n", ""),
    (VOTES, "voters.intersection(members).count()", "voters.len() + 1"),
    (VOTES, "            && members_agree(fraction", "            || members_agree(fraction"),
    (VOTES, "is_some_and(|decided| decided != report)", "is_some_and(|_| false)"),
    (VOTES, "entry.decided.is_some() || before ||", "entry.decided.is_some() ||"),
    (VOTES, "> OUTSTANDING_VOTE_LIMIT", ">= OUTSTANDING_VOTE_LIMIT"),
    (VOTES, "entry.decided.as_ref() != Some(p)", "true"),
    (VOTES, "!self.has_report(&event, report) && ", ""),
    (VOTES, "DEPOSIT_USD: u64 = 5_000_000", "DEPOSIT_USD: u64 = 5_000_001"),
    (MACHINE, "if payload.usd >= BRIDGE2_AMOUNT_EXCLUSIVE_MAX", "if payload.usd > BRIDGE2_AMOUNT_EXCLUSIVE_MAX"),
    (MACHINE, "if eth_id.event_type != Node115BridgeEvent::Deposit", "if false"),
    (MACHINE, "if eth_id.block_number <= self.last_pruned", "if eth_id.block_number < self.last_pruned"),
    (MACHINE, "if finished && !self.eth_id_to_deposit_votes.has_report(&event, payload)", "if false"),
    (MACHINE, "self.bal.saturating_add(payload.usd)", "self.bal.wrapping_add(payload.usd)"),
]


def main():
    survived = 0
    for path, old, new in MUTANTS:
        source = path.read_text()
        if source.count(old) != 1:
            sys.exit(f"not unique: {old!r}")
        try:
            path.write_text(source.replace(old, new))
            run = subprocess.run(
                ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path", "src/bridge/Cargo.toml",
                 "--test", "deposit_votes_emulated"], capture_output=True, text=True)
        finally:
            path.write_text(source)
        failed = "test result: FAILED" in run.stdout
        survived += not failed
        print(("killed   " if failed else "SURVIVED ") + " ".join(f"{old} -> {new}".split()))
    print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} killed")
    sys.exit(bool(survived))


if __name__ == "__main__":
    main()
