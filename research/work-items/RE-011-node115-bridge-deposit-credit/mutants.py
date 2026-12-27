#!/usr/bin/env python3
"""Break the hl-node side one rule at a time; its unit tests or tests/deposit_votes.rs must fail each time.

Run from the repository root. The sources are restored afterwards.
"""
from pathlib import Path
import subprocess
import sys

VOTES, ACTIONS, USD = (Path("src/hl-node/src") / name for name in ("l1_validators.rs", "block_actions.rs", "usd.rs"))
MUTANTS = [
    (VOTES, "store.history.get(&epoch).ok_or(", "store.history.values().next_back().ok_or("),
    (VOTES, "power: member.other.power()", "power: 1"),
    (VOTES, "Err(_) if by_member", "Err(_) if true"),
    (VOTES, "(DepositOutcome::Finished { credited: true })", "(DepositOutcome::Finished { credited: false })"),
    (VOTES, "if !accounts.contains_key(&user) && ", "if "),
    (VOTES, "validators.unpaid.insert(user);", ""),
    (VOTES, "balance.saturating_add(usd)", "usd"),
    (VOTES, "VoteEthDeposit(vote) => Some(Self { vote, by_member: false })",
     "VoteEthDeposit(vote) => Some(Self { vote, by_member: true })"),
    (VOTES, "store.periodic_publish(round,", "store.periodic_publish(0,"),
    (ACTIONS, "= publish(&mut ledgers.l1_validators) {", "= None::<u64> {"),
    (ACTIONS, '"l1ValidatorVoteBridgeDeposit", _)\n                if ledgers.l1_validators.store.is_some() && !ledgers.perps',
     '"l1ValidatorVoteBridgeDeposit", _)\n                if !ledgers.perps'),
    (ACTIONS, "usd_sends, &mut moves, native, (signer, unpaid)", "usd_sends, &mut moves, native, (signer, unpaid && false)"),
    (USD, "!unpaid && (known", "(known"),
]


def failures():
    run = subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--no-fail-fast", "--manifest-path",
         "src/hl-node/Cargo.toml", "--lib", "--test", "deposit_votes"], capture_output=True, text=True)
    if "test result:" not in run.stdout:
        sys.exit(f"does not compile\n{run.stderr[-2000:]}")
    return {line for line in run.stdout.splitlines() if line.startswith("test ") and line.endswith("... FAILED")}


def main():
    survived = 0
    before = failures()                          # a test that fails without a fault does not count
    print("fail on the unchanged sources:", *sorted(before))
    for path, old, new in MUTANTS:
        source = path.read_text()
        if source.count(old) != 1:
            sys.exit(f"not unique: {old!r}")
        try:
            path.write_text(source.replace(old, new))
            failed = bool(failures() - before)
        finally:
            path.write_text(source)
        survived += not failed
        print(("killed   " if failed else "SURVIVED ") + " ".join(f"{old} -> {new}".split()), flush=True)
    print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} killed")
    sys.exit(bool(survived))


if __name__ == "__main__":
    main()
