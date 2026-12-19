#!/usr/bin/env python3
"""Corruption controls for tests/vote_time_vectors.rs (RE-008-node115-vote-time-emulation).

Each control rewrites one statement of the consensus model, runs the vector test and
requires a failure; the original file content is always restored. The baseline run must
pass. Prints a compact log (rust-controls.log is its retained copy).
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "src/node115-consensus/src"
CMD = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
       str(ROOT / "src/node115-consensus/Cargo.toml"), "--test", "vote_time_vectors"]
VOTING = SRC / "voting.rs"
TIME = SRC / "round_progression.rs"
BATCH = SRC / "voting/batch_lookup.rs"
CONTROLS = [
    ("R1 an equal clock fails the pacing gate", VOTING,
     "        if round_state.clock < round_state.min_vote_time {",
     "        if round_state.clock <= round_state.min_vote_time {"),
    ("R2 the pacing gate compares dates unsigned", VOTING,
     "        if round_state.clock < round_state.min_vote_time {",
     "        if (round_state.clock.0 as u32, round_state.clock.1, round_state.clock.2)\n"
     "            < (round_state.min_vote_time.0 as u32, round_state.min_vote_time.1,\n"
     "               round_state.min_vote_time.2) {"),
    ("R3 the pacing gate compares seconds signed", VOTING,
     "        if round_state.clock < round_state.min_vote_time {",
     "        if (round_state.clock.0, round_state.clock.1 as i32, round_state.clock.2)\n"
     "            < (round_state.min_vote_time.0, round_state.min_vote_time.1 as i32,\n"
     "               round_state.min_vote_time.2) {"),
    ("R4 the current round may equal the last voted round", VOTING,
     "        if cur_round <= round_state.last_voted_round || cur_round <= self.committed_round {",
     "        if cur_round < round_state.last_voted_round || cur_round <= self.committed_round {"),
    ("R5 a block at 1970-01-01 00:00:00 passes", VOTING,
     "                if child.time <= PACKED_UNIX_EPOCH {",
     "                if false {"),
    ("R6 a drift of exactly 3.5 s is rejected", VOTING,
     "        if drift_nanos > MAX_FUTURE_BLOCK_DRIFT_NANOS {",
     "        if drift_nanos >= MAX_FUTURE_BLOCK_DRIFT_NANOS {"),
    ("R7 the clock's leap second never counts", TIME,
     "    if secs_a > secs_b && frac_b >= 1_000_000_000 {",
     "    if false && frac_b >= 1_000_000_000 {"),
    ("R8 day numbers without leap days", TIME,
     "    year.div_euclid(400) * 146_097 + y * 365 + leap_days_before(y) + ((date >> 4) & 0x1ff) as i64",
     "    year.div_euclid(400) * 146_097 + y * 365 + ((date >> 4) & 0x1ff) as i64"),
    ("R9 the set round is always f40", VOTING,
     "        let validator_set_round = if certificate.f38.saturating_add(1) == certificate.f30 {",
     "        let validator_set_round = if false {"),
    ("R10 the next leader round is the QC round plus 1", VOTING,
     "        let next_leader_round = block.parent_round.saturating_add(2);",
     "        let next_leader_round = block.parent_round.saturating_add(1);"),
    ("R11 the last voted round is not written", VOTING,
     "        round_state.last_voted_round = block.block_round;",
     "        round_state.last_voted_round = round_state.last_voted_round;"),
    ("R12 pacing applies without the pacing byte", VOTING,
     "        let pacing = if round_state.vote_pacing_enabled {",
     "        let pacing = if true {"),
    ("R13 the earliest vote time grows from its old value", VOTING,
     "        round_state.min_vote_time = packed_add_subsecond(round_state.clock, pacing as u32);",
     "        round_state.min_vote_time = packed_add_subsecond(round_state.min_vote_time, pacing as u32);"),
    ("R14 an equal parent time passes", VOTING,
     "            if child.time <= parent.time {",
     "            if child.time < parent.time {"),
    ("R15 parent dates compare unsigned", VOTING,
     "            if child.time <= parent.time {",
     "            if (child.time.0 as u32, child.time.1, child.time.2)\n"
     "                <= (parent.time.0 as u32, parent.time.1, parent.time.2) {"),
    ("R16 parent seconds compare signed", VOTING,
     "            if child.time <= parent.time {",
     "            if (child.time.0, child.time.1 as i32, child.time.2)\n"
     "                <= (parent.time.0, parent.time.1 as i32, parent.time.2) {"),
    ("R17 parent nanoseconds compare signed", VOTING,
     "            if child.time <= parent.time {",
     "            if (child.time.0, child.time.1, child.time.2 as i32)\n"
     "                <= (parent.time.0, parent.time.1, parent.time.2 as i32) {"),
    ("R18 the walk stops after the first parent", VOTING,
     "            child = parent;\n",
     "            let _ = parent;\n            break;\n"),
    ("R19 a missing parent is reported as an incomplete chain", VOTING,
     "                return if child.parent_hash == block.parent_hash {",
     "                return if false {"),
    ("R20 the genesis bound compares dates unsigned", VOTING,
     "                if child.time <= PACKED_UNIX_EPOCH {",
     "                if (child.time.0 as u32, child.time.1, child.time.2)\n"
     "                    <= (PACKED_UNIX_EPOCH.0 as u32, PACKED_UNIX_EPOCH.1, PACKED_UNIX_EPOCH.2) {"),
    ("R21 the genesis bound compares seconds signed", VOTING,
     "                if child.time <= PACKED_UNIX_EPOCH {",
     "                if (child.time.0, child.time.1 as i32, child.time.2)\n"
     "                    <= (PACKED_UNIX_EPOCH.0, PACKED_UNIX_EPOCH.1 as i32, PACKED_UNIX_EPOCH.2) {"),
    ("R22 the genesis bound compares nanoseconds signed", VOTING,
     "                if child.time <= PACKED_UNIX_EPOCH {",
     "                if (child.time.0, child.time.1, child.time.2 as i32)\n"
     "                    <= (PACKED_UNIX_EPOCH.0, PACKED_UNIX_EPOCH.1, PACKED_UNIX_EPOCH.2 as i32) {"),
    # Review fix: a lookup that compares the first 31 key bytes must fail the late-byte vectors.
    ("R23 the parent lookup compares 31 key bytes", VOTING,
     "            let Some(parent) = self.pending_blocks.get(&child.parent_hash) else {",
     "            let Some(parent) = self.pending_blocks.iter()\n"
     "                .find(|(k, _)| k[..31] == child.parent_hash[..31]).map(|(_, b)| b) else {"),
    ("R24 the ancestor walk compares 31 key bytes", VOTING,
     "            let Some(block) = self.pending_blocks.get(&cur_hash) else {",
     "            let Some(block) = self.pending_blocks.iter()\n"
     "                .find(|(k, _)| k[..31] == cur_hash[..31]).map(|(_, b)| b) else {"),
    # Batch loop 0x2e07d67..0x2e07dc1 and 0x2e1f740.
    ("R25 only the candidate's batches are checked", VOTING,
     "            for tx_hash in &child.tx_hashes {",
     "            for tx_hash in child.tx_hashes.iter().filter(|_| std::ptr::eq(child, &block)) {"),
    ("R26 the second batch map is never searched", BATCH,
     "        if first.is_some() {",
     "        if true {"),
    ("R27 a missing batch is requested with reason 4", VOTING,
     "                    request(child.block_hash, 3);",
     "                    request(child.block_hash, 4);"),
    ("R28 a missing batch request names the batch hash", VOTING,
     "                    request(child.block_hash, 3);",
     "                    request(*tx_hash, 3);"),
    ("R29 the batch ring searches compare 31 key bytes", BATCH,
     "    rows.binary_search_by(|(k, _)| k.cmp(key))",
     "    rows.binary_search_by(|(k, _)| k[..31].cmp(&key[..31]))"),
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
    originals = {path: path.read_text(encoding="utf-8") for path in (VOTING, TIME, BATCH)}
    log, status = [], 0
    try:
        code, out = run("baseline")
        log += out
        status |= code != 0
        for label, path, old, new in CONTROLS:
            original = originals[path]
            if original.count(old) != 1:
                log.append(f"== {label}: statement not found once")
                status = 1
                continue
            path.write_text(original.replace(old, new), encoding="utf-8")
            try:
                code, out = run(label)
            finally:
                path.write_text(original, encoding="utf-8")
            log += out
            status |= code == 0
    finally:
        for path, text in originals.items():
            path.write_text(text, encoding="utf-8")
    print("\n".join(log))
    print("OK" if not status else "FAILED")
    return int(status)


if __name__ == "__main__":
    sys.exit(main())
