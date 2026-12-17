#!/usr/bin/env python3
"""Corruption controls for tests/certified_fifo_vectors.rs (RE-008-node115-certified-fifo-emulation).

Each control rewrites one statement of src/node115-consensus/src/voting/certified.rs (or,
for M9 and M10, round_progression.rs), runs the vector test and requires a failure; the
original file content is always restored.
The baseline run must pass. Prints a compact log (rust-controls.log is its retained copy).
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MODEL = ROOT / "src/node115-consensus/src/voting/certified.rs"
ROUNDS = ROOT / "src/node115-consensus/src/round_progression.rs"
CMD = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
       str(ROOT / "src/node115-consensus/Cargo.toml"), "--test", "certified_fifo_vectors"]
CONTROLS = [
    ("M1 do not queue a new key",
     "                slot.insert(value);\n                self.order.push_back(key);\n",
     "                slot.insert(value);\n"),
    ("M2 queue a replaced key again",
     "            Entry::Occupied(mut slot) => {\n                slot.insert(value);\n",
     "            Entry::Occupied(mut slot) => {\n                slot.insert(value);\n"
     "                self.order.push_back(key);\n"),
    ("M3 trim while the queue reaches the limit",
     "while self.order.len() as u64 > self.limit {", "while self.order.len() as u64 >= self.limit {"),
    ("M4 evict the newest key",
     "let Some(oldest) = self.order.pop_front() else {", "let Some(oldest) = self.order.pop_back() else {"),
    ("M5 leave the evicted key in the map",
     "            map.remove(&oldest);\n", "            let _ = oldest;\n"),
    ("M6 skip the trim after a replacement",
     "            Entry::Occupied(mut slot) => {\n                slot.insert(value);\n            }\n",
     "            Entry::Occupied(mut slot) => {\n                slot.insert(value);\n                return;\n            }\n"),
    ("M7 keep the old payload of a present key",
     "            Entry::Occupied(mut slot) => {\n                slot.insert(value);\n",
     "            Entry::Occupied(slot) => {\n                let _ = slot;\n"),
    ("M8 a limit of 10,000",
     "pub const CERTIFIED_LIMIT: u64 = 100_000;", "pub const CERTIFIED_LIMIT: u64 = 10_000;"),
    ("M9 start the clock at zero",
     "            clock: PACKED_UNIX_EPOCH,\n", "            clock: (0, 0, 0),\n", ROUNDS),
    ("M10 start the earliest vote time at zero",
     "            min_vote_time: PACKED_UNIX_EPOCH,\n", "            min_vote_time: (0, 0, 0),\n", ROUNDS),
]


def run(label):
    proc = subprocess.run(CMD, cwd=ROOT, capture_output=True, text=True)
    lines = (proc.stdout + proc.stderr).splitlines()
    keep = [f"== {label}: exit {proc.returncode}"]
    for i, line in enumerate(lines):
        if line.startswith("test ") or line.startswith("test result"):
            keep.append(line)
        elif "panicked at" in line and i + 1 < len(lines):
            keep.append(line.split("' (")[0] + "' " + line.split(" panicked at ")[1])
            keep.append("  " + lines[i + 1])
    return proc.returncode, keep


def main():
    originals = {path: path.read_text(encoding="utf-8") for path in (MODEL, ROUNDS)}
    log, status = [], 0
    try:
        code, out = run("baseline")
        log += out
        status |= code != 0
        for label, old, new, *where in CONTROLS:
            path = where[0] if where else MODEL
            original = originals[path]
            if original.count(old) != 1:
                log.append(f"== {label}: statement not found once")
                status = 1
                continue
            path.write_text(original.replace(old, new), encoding="utf-8")
            code, out = run(label)
            path.write_text(original, encoding="utf-8")
            log += out
            status |= code == 0
    finally:
        for path, original in originals.items():
            path.write_text(original, encoding="utf-8")
    print("\n".join(log))
    print("OK" if not status else "FAILED")
    return int(status)


if __name__ == "__main__":
    sys.exit(main())
