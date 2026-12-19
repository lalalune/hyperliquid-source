#!/usr/bin/env python3
"""Corruption controls for RecordingLedger::end_block, the freeze-block flush of the drain 0x51fd0d0.

Each mutant changes one native decision of the flush in src/bridge/src/finalized_withdrawal.rs. Only the oracle test
src/bridge/tests/ledger_writer_sync_emulated.rs is run, so every kill comes from the interpreted target rows. The
source file is restored afterwards. Run from the repository root.
"""
import subprocess
import sys
from pathlib import Path

SRC = Path("src/bridge/src/finalized_withdrawal.rs")
GATE = "        if !freeze || self.block_time.is_none() {\n"
FLUSH = "            recorder.writer.flush();\n"
BODY = ("        self.drain_block();\n" + GATE + "            return;\n        }\n"
        "        if let Some(recorder) = self.recorder.as_mut() {\n" + FLUSH + "        }\n")
MUTANTS = [
    ("flush without the freeze flag (0x51fe0eb)", GATE, "        if self.block_time.is_none() {\n"),
    ("flush without a block time (0x51fd0e1)", GATE, "        if !freeze {\n"),
    ("no block time blocks only the buffer-mode flush (0x51fd0e1 skips every mode)", GATE,
     "        let buffered = matches!(\n            self.recorder.as_ref().map(|recorder| &recorder.mode),\n"
     "            Some(RecorderMode::Buffer(_))\n        );\n"
     "        if !freeze || (self.block_time.is_none() && buffered) {\n"),
    ("the shift byte suppresses the flush (self+0xb68 is read only for the line's local time)", GATE,
     "        if !freeze || self.block_time.is_none() || self.shift != 0 {\n"),
    ("flush only in buffer mode (js 0x51fe0e8 at 0x51fdeb5)", FLUSH,
     "            if matches!(recorder.mode, RecorderMode::Buffer(_)) {\n    " + FLUSH + "            }\n"),
    ("no flush (0x51fe0fd)", FLUSH, ""),
    ("flush twice (0x51fe105)", FLUSH, FLUSH + FLUSH),
    ("flush before the drained line (0x51fe045)", BODY,
     "        if freeze && self.block_time.is_some() {\n            if let Some(recorder) = self.recorder.as_mut() {\n"
     "    " + FLUSH + "            }\n        }\n        self.drain_block();\n"),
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
                ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path", "src/bridge/Cargo.toml",
                 "--test", "ledger_writer_sync_emulated"],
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
