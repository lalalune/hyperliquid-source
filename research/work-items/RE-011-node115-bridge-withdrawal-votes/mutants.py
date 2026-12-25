#!/usr/bin/env python3
"""Break the Rust withdrawal steps one rule at a time; a test of the two crates below must fail each time.

Run from the repository root. The sources are restored afterwards.
"""
from pathlib import Path
import subprocess
import sys

MACHINE, NODE = Path("src/bridge/src/machine.rs"), Path("src/hl-node/src/withdrawal_votes.rs")
BRIDGE_TEST = ["src/bridge/Cargo.toml", "--test", "withdrawal_votes_emulated"]
NODE_TEST = ["src/hl-node/Cargo.toml", "--lib", "withdrawal_votes"]
MUTANTS = [
    (MACHINE, "self.finished_withdrawal_to_time.insert(key, now);", ""),
    (MACHINE, "if usd >= BRIDGE2_AMOUNT_EXCLUSIVE_MAX", "if usd > BRIDGE2_AMOUNT_EXCLUSIVE_MAX"),
    (MACHINE, "if amount >= BRIDGE2_AMOUNT_EXCLUSIVE_MAX", "if amount > BRIDGE2_AMOUNT_EXCLUSIVE_MAX"),
    (MACHINE, "pending.destination != destination || pending.usd != usd", "pending.usd != usd"),
    (MACHINE, "pending.destination != destination || pending.usd != usd", "pending.destination != destination"),
    (MACHINE, "p.destination == destination && p.usd == amount", "p.usd == amount"),
    (MACHINE, "p.destination == destination && p.usd == amount", "p.destination == destination"),
    (MACHINE, "pending.signed || signed_by_quorum(sigs, valset)", "pending.signed"),
    (MACHINE, "pending.signed = true;", ""),
    (MACHINE, ".entry(hash)", ".entry([0; 32])"),
    (MACHINE, "if before || !has_bridge_quorum_for_voters(voters, valset)", "if !has_bridge_quorum_for_voters(voters, valset)"),
    (MACHINE, "known.is_none() && ", ""),
    (MACHINE, "_votes(&validator) > OUTSTANDING_VOTE_LIMIT", "_votes(&validator) >= OUTSTANDING_VOTE_LIMIT"),
    (MACHINE, "self.withdrawal_finalized_votes.remove(&key);", ""),
    (MACHINE, "self.withdrawal_signatures.remove(&key);", ""),
    (MACHINE, "if deposit.finalized_time <= cutoff", "if deposit.finalized_time < cutoff"),
    (MACHINE, ".retain(|_, time| *time > cutoff)", ".retain(|_, time| *time >= cutoff)"),
    (MACHINE, ".retain(|event, _| event.block_number > max_block)", ".retain(|event, _| event.block_number >= max_block)"),
    (NODE, "(BridgeMachineError::UnknownValidator(_), Some(tag)) => tag,", ""),
    (NODE, "exchange_agent_digest(payload.source, payload.connection_id", "exchange_agent_digest(\"b\", payload.connection_id"),
    (NODE, "recover_address(&*CURVE, signature, &digest)", "recover_address(&*CURVE, signature, &payload.connection_id)"),
]


def outcome(path):
    run = subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
         *(BRIDGE_TEST if path == MACHINE else NODE_TEST)], capture_output=True, text=True)
    return "failed" if "test result: FAILED" in run.stdout else "passed" if run.returncode == 0 else "not built"


def main():
    if [outcome(MACHINE), outcome(NODE)] != ["passed", "passed"]:
        sys.exit("the tests must pass on the unchanged sources")
    survived = 0
    for path, old, new in MUTANTS:
        source = path.read_text()
        if source.count(old) != 1:
            sys.exit(f"not unique: {old!r}")
        try:
            path.write_text(source.replace(old, new))
            result = outcome(path)
        finally:
            path.write_text(source)
        if result == "not built":
            sys.exit(f"does not compile: {new!r}")
        failed = result == "failed"
        survived += not failed
        print(("killed   " if failed else "SURVIVED ") + " ".join(f"{old} -> {new}".split()), flush=True)
    print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} killed")
    sys.exit(bool(survived))


if __name__ == "__main__":
    main()
