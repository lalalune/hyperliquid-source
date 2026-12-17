#!/usr/bin/env python3
"""Corruption controls for the recording ledger sink.

Each mutant changes one native decision of 0x51fb310 or 0x51ca4e0 in `RecordingLedger` (or its clock arithmetic) in
src/bridge/src/finalized_withdrawal.rs. Only the oracle test src/bridge/tests/ledger_recorder_emulated.rs is run, so
every kill comes from the interpreted target rows. The source file is restored afterwards. Run from the repository
root.
"""
import subprocess
import sys
from pathlib import Path

SRC = Path("src/bridge/src/finalized_withdrawal.rs")
MUTANTS = [
    ("clock read before the None test (0x51fb369)",
     "        let Some(recorder) = self.recorder.as_mut() else {\n"
     "            return;\n"
     "        };\n"
     "        let now = (self.clock)();\n",
     "        let now = (self.clock)();\n"
     "        let Some(recorder) = self.recorder.as_mut() else {\n"
     "            return;\n"
     "        };\n"),
    ("event line given a second reading (0x51ca572)",
     "RecorderMode::EventLine => recorder.writer.event_line(&now, &record),",
     "RecorderMode::EventLine => recorder.writer.event_line(&(self.clock)(), &record),"),
    ("buffer prepends (0x51ca541)", "RecorderMode::Buffer(records) => records.push(record),",
     "RecorderMode::Buffer(records) => records.insert(0, record),"),
    ("block line without a block time (0x51ca582)",
     "                let Some(block_time) = self.block_time else {\n"
     "                    return;\n"
     "                };\n",
     "                let block_time = self.block_time.unwrap_or_default();\n"),
    ("local_time from the first reading (0x51ca59d)", "let mut local_time = (self.clock)();",
     "let mut local_time = now;"),
    ("shift only for byte 1 (0x51ca5a3)", "if self.shift != 0 {", "if self.shift == 1 {"),
    ("shift of 0.01 s (0x4593e0)", "pub const LOCAL_TIME_SHIFT_NANOS: i64 = 100_000_000;",
     "pub const LOCAL_TIME_SHIFT_NANOS: i64 = 10_000_000;"),
    ("leap second always left (0x162a9a0)", "if nanos < 2 * NANOS - LOCAL_TIME_SHIFT_NANOS {", "if false {"),
    ("no midnight carry (0x162a9a0)", "if seconds >= 86_400 {", "if seconds >= 86_401 {"),
    ("no day 366 (0x16290d0)", "if ordinal < 365 + u32::from(leap) {", "if ordinal < 365 {"),
    ("no year rollover (0x16290d0)", "} else if year < 262_142 {", "} else if year < 0 {"),
    ("old year flags kept (0x16290d0)", "date = first_day_of(year + 1);",
     "date = (date & 0xf) | ((year + 1) as u32) << 13 | 1 << 4;"),
    ("overflow keeps the clock (0x4679d0)", "            return CLOCK_MAX;\n", "            return clock;\n"),
    ("block number byte-swapped (0x51ca742)", "block_number: self.block_number,",
     "block_number: self.block_number.swap_bytes(),"),
    # Review round 1 (bytes reviewer B1-B5, evidence reviewer M1-M4): boundaries the 8 shifted rows did not pin.
    # Each is killed only by clock_sweep.tsv, whose rows come from the same interpreted path.
    ("leap second kept at exactly 1.9e9 (B1/M2, setl 0x162a9e7)",
     "if nanos < 2 * NANOS - LOCAL_TIME_SHIFT_NANOS {", "if nanos <= 2 * NANOS - LOCAL_TIME_SHIFT_NANOS {"),
    ("carry only above 1e9 (B2, cmp 0x162aa25)",
     "    nanos += LOCAL_TIME_SHIFT_NANOS;\n    if nanos >= NANOS {\n",
     "    nanos += LOCAL_TIME_SHIFT_NANOS;\n    if nanos > NANOS {\n"),
    ("carry always taken (M1, jbe 0x162aa2b)",
     "    nanos += LOCAL_TIME_SHIFT_NANOS;\n    if nanos >= NANOS {\n",
     "    nanos += LOCAL_TIME_SHIFT_NANOS;\n    if nanos >= 0 {\n"),
    ("no century rule in the new year's flags (B3/M3, table 0x46be3b)",
     "let common = year % 4 != 0 || (year % 100 == 0 && year % 400 != 0);", "let common = year % 4 != 0;"),
    ("last year 262141 (B4, add 0x1629259)", "} else if year < 262_142 {", "} else if year < 262_141 {"),
    ("leap second only above 1e9 (B5, cmp 0x162a9c9)",
     "    if nanos >= NANOS {\n        if nanos < 2",
     "    if nanos > NANOS {\n        if nanos < 2"),
    ("day 366 by year % 4 instead of the flag bit (M4, shl 0x16290f2)",
     "let leap = date & 8 == 0;", "let leap = (date as i32 >> 13) % 4 == 0;"),
    ("weekday code of the new year off by one day (table 0x46be3b)",
     "let weekday = ((days_before(year) - 1).rem_euclid(7) + 6) % 7 + 1;",
     "let weekday = (days_before(year).rem_euclid(7) + 6) % 7 + 1;"),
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
                 "--test", "ledger_recorder_emulated"],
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
