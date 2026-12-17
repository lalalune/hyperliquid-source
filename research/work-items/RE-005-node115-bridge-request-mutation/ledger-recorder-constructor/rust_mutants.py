#!/usr/bin/env python3
"""Corruption controls for the recorder setup of the constructor 0x51cf360.

Each mutant changes one native decision of 0x51cf360 in src/bridge/src/finalized_withdrawal.rs (OutputMode,
RecorderFlags, RECORDER_SLOTS, RecordingLedger::new). Only the oracle test
src/bridge/tests/ledger_recorder_constructor_emulated.rs is run, so every kill comes from the interpreted target rows.
The source file is restored afterwards. Run from the repository root.
"""
import subprocess
import sys
from pathlib import Path

SRC = Path("src/bridge/src/finalized_withdrawal.rs")
MUTANTS = [
    ("both flags select by-block (0x51cf3fb)", "(true, true) => Err(MODE_CONFLICT_PANIC),",
     "(true, true) => Ok(Self::ByBlock),"),
    ("both flags select streaming (0x51cf3fb)", "(true, true) => Err(MODE_CONFLICT_PANIC),",
     "(true, true) => Ok(Self::Streaming),"),
    ("by-block suffix _batch (template 0x44aec9)", 'format!("{base}_by_block")', 'format!("{base}_batch")'),
    ("streaming suffix _stream (template 0x4415a7)", 'format!("{base}_streaming")', 'format!("{base}_stream")'),
    ("by-block mode word i64::MIN (0x51cf447)", "Self::ByBlock => RecorderMode::Buffer(Vec::new()),",
     "Self::ByBlock => RecorderMode::EventLine,"),
    ("streaming mode word a vector (0x51cf5dd)", "Self::Streaming => RecorderMode::BlockLine,",
     "Self::Streaming => RecorderMode::Buffer(Vec::new()),"),
    ("TWAP enabled by the raw-book byte (0x51cf4cf)",
     "            1 | 3 => self.write_fills,\n            2 => self.write_raw_book_diffs,\n",
     "            1 => self.write_fills,\n            2 | 3 => self.write_raw_book_diffs,\n"),
    ("slots in construction order (0x51d0788, 0x51d07a0)",
     '    "node_raw_book_diffs",\n    "node_twap_statuses",\n',
     '    "node_twap_statuses",\n    "node_raw_book_diffs",\n'),
    ("misc events always built (0x51cfc14)", "            5 => self.write_misc_events,\n",
     "            5 => true,\n"),
    ("withdraw recorder at slot 6 (self+0x860)", "pub const MISC_EVENTS_SLOT: usize = 5;",
     "pub const MISC_EVENTS_SLOT: usize = 6;"),
    ("shift only for a nonempty bucket (0x51d0a80)", "shift: u8::from(replica_s3_bucket.is_some()),",
     "shift: u8::from(replica_s3_bucket.is_some_and(|bucket| !bucket.is_empty())),"),
    ("constructor sets a block time (0x51d0a75)", "            block_time: None,\n            shift: u8::from(",
     "            block_time: Some([0; 12]),\n            shift: u8::from("),
]


def main():
    original = SRC.read_text()
    survived = 0
    try:
        for name, old, new in MUTANTS:
            if original.count(old) != 1:
                sys.exit(f"mutant site not unique: {name}")
            SRC.write_text(original.replace(old, new))
            run = subprocess.run(
                ["cargo", "test", "--offline", "--locked", "--manifest-path", "src/bridge/Cargo.toml",
                 "--test", "ledger_recorder_constructor_emulated"],
                capture_output=True, text=True)
            failing = [l.split()[1] for l in run.stdout.splitlines() if l.startswith("test ") and l.endswith("FAILED")]
            killed = run.returncode != 0 and bool(failing)
            survived += not killed
            print(f"mutant {name}: {'killed by ' + ', '.join(failing) if killed else 'SURVIVED'}")
    finally:
        SRC.write_text(original)
    print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} mutants killed")
    sys.exit(1 if survived else 0)


if __name__ == "__main__":
    main()
