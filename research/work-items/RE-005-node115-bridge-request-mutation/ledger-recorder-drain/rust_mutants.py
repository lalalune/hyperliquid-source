#!/usr/bin/env python3
"""Corruption controls for RecordingLedger::drain_block.

Each mutant changes one native decision of the drain 0x51fd0d0 in src/bridge/src/finalized_withdrawal.rs. Only the
oracle test src/bridge/tests/ledger_recorder_drain_emulated.rs is run, so every kill comes from the interpreted
target rows. The source file is restored afterwards. Run from the repository root.
"""
import subprocess
import sys
from pathlib import Path

SRC = Path("src/bridge/src/finalized_withdrawal.rs")
TAKE = "let events = std::mem::take(records);"
MUTANTS = [
    ("drain without a block time (0x51fd0e1)",
     "    pub fn drain_block(&mut self) {\n        let Some(block_time) = self.block_time else {\n            return;\n"
     "        };\n",
     "    pub fn drain_block(&mut self) {\n        let block_time = self.block_time.unwrap_or_default();\n"),
    ("clock read before the block-time test (0x51fd0e1)", "    pub fn drain_block(&mut self) {\n",
     "    pub fn drain_block(&mut self) {\n        let _ = (self.clock)();\n"),
    ("non-buffer modes drained (0x51fdeb5)",
     "        let RecorderMode::Buffer(records) = &mut recorder.mode else {\n            return;\n        };\n",
     "        let mut none = Vec::new();\n        let records = match &mut recorder.mode {\n"
     "            RecorderMode::Buffer(records) => records,\n            _ => &mut none,\n        };\n"),
    ("buffer copied, not taken (0x51fdedb)", TAKE, "let events = records.clone();"),
    ("empty buffer writes no line (0x51fdead)", TAKE,
     TAKE + "\n        if events.is_empty() {\n            return;\n        }"),
    ("events reversed (0x51fe049)", TAKE, "let mut " + TAKE[4:] + "\n        events.reverse();"),
    ("no shift in the drain (0x51fdf07)", "        let local_time = if self.shift == 0 {",
     "        let local_time = if true {"),
    ("block number plus one (0x51fe086)", "        let block_number = self.block_number;\n",
     "        let block_number = self.block_number.wrapping_add(1);\n"),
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
                 "--test", "ledger_recorder_drain_emulated"],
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
