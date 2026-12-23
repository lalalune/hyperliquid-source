#!/usr/bin/env python3
"""Break the Rust bridge one rule at a time; tests/state_bytes_sequence_emulated.rs must fail each time.

Run from the repository root. The sources are restored afterwards.
"""
from pathlib import Path
import subprocess
import sys

CRATE = Path("src/bridge")
MACHINE, VOTES, DVP, STATS, RMP = (
    "src/machine.rs", "src/deposit_votes.rs", "src/dvp.rs", "src/stats.rs", "src/state_rmp.rs")
MUTANTS = [
    (MACHINE, "        self.dvp.push_back((now, EthEventId { block_number, t, event_type, log_index, tx_hash }));\n", ""),
    (MACHINE, "self.dvp.push_back((now, EthEventId", "self.dvp.push_front((now, EthEventId"),
    (MACHINE, "block_number > self.last_pruned_deposit_block_number\n", "block_number >= self.last_pruned_deposit_block_number\n"),
    (VOTES, "let mut entry = self.entries.remove(event)?;", "let mut entry = self.entries.get(event)?.clone();"),
    (DVP, "if delay < 2 * SECOND - nanos {", "if false {"),
    (DVP, "if delay < 2 * SECOND - nanos {", "if delay <= 2 * SECOND - nanos {"),
    (DVP, "Err(_) if delay > 0.0 && (delay * 1e6).is_finite() => LIMIT,", "Err(_) if delay > 0.0 => LIMIT,"),
    (DVP, "nanos.min(LIMIT)", "nanos"),
    (DVP, "if year > 262_142 {", "if false {"),
    (STATS, "matures_at(time, *dvpd) <= now", "matures_at(time, *dvpd) < now"),
    (RMP, "vts: vec![(vote, vks)],", "vts: if vks.is_empty() { Vec::new() } else { vec![(vote, vks)] },"),
    (RMP, "ValidatorSetSignatureState { qst: round.decided.then_some(()), vts: vec![((), vks)] }",
     "ValidatorSetSignatureState { qst: round.decided.then_some(()), vts: if vks.is_empty() { Vec::new() } else { vec![((), vks)] } }"),
    (RMP, "qst: round.decided.then_some(())", "qst: None"),
    (RMP, "qst: votes.decided.then_some(())", "qst: None"),
    (RMP, "qst: pending.signed.then_some(vote)", "qst: None"),
]


def main():
    survived = 0
    for name, old, new in MUTANTS:
        path = CRATE / name
        source = path.read_text()
        if source.count(old) != 1:
            sys.exit(f"{source.count(old)} times in {path}: {old!r}")
        try:
            path.write_text(source.replace(old, new))
            run = subprocess.run(
                ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path", "src/bridge/Cargo.toml",
                 "--test", "state_bytes_sequence_emulated"], capture_output=True, text=True)
        finally:
            path.write_text(source)
        failed = "test result: FAILED" in run.stdout
        if not failed and "test result: ok" not in run.stdout:
            sys.exit(f"does not compile: {new!r}\n{run.stderr[-2000:]}")
        survived += not failed
        print(("killed   " if failed else "SURVIVED ") + " ".join(f"{name}: {old} -> {new}".split()), flush=True)
    print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} killed")
    sys.exit(bool(survived))


if __name__ == "__main__":
    main()
