#!/usr/bin/env python3
"""Corruption controls for tests/advance_round_vectors.rs (RE-008-node115-advance-round-emulation).

Each control rewrites one statement of src/node115-consensus/src/round_progression.rs, runs
the vector test and requires a failure; the original file content is always restored.
The baseline run must pass. Prints a compact log (rust-controls.log is its retained copy).
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MODEL = ROOT / "src/node115-consensus/src/round_progression.rs"
CMD = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
       str(ROOT / "src/node115-consensus/Cargo.toml"), "--test", "advance_round_vectors"]
CONTROLS = [
    ("M1 treat an equal certificate round as stale",
     "if cert_round < cur_round {", "if cert_round <= cur_round {"),
    ("M2 report the TC code for a same-round QC",
     "        RoundMetricCode::SameRoundTc\n", "        RoundMetricCode::SameRoundQc\n"),
    ("M3 ask for the leader of the old round",
     "        .proposer_from_histories(new_round, state.history_round)",
     "        .proposer_from_histories(cur_round, state.history_round)"),
    ("M4 keep the timeout counter",
     "    state.timeout_counter = 0;", "    state.timeout_counter = state.timeout_counter;"),
    # Review finding 1 (mutation R2): test the last voted round before the skipped round.
    ("M5 rank the voted test ahead of the skipped-round test",
     "        Some(if cert_round != cur_round {\n"
     "            AdvanceTransitionKind::SkippedRound\n"
     "        } else if state.last_voted_round == cur_round {\n"
     "            AdvanceTransitionKind::SameRoundVoted\n",
     "        Some(if state.last_voted_round == cur_round {\n"
     "            AdvanceTransitionKind::SameRoundVoted\n"
     "        } else if cert_round != cur_round {\n"
     "            AdvanceTransitionKind::SkippedRound\n"),
    # Review finding 2 (mutation R1): clear the leader timer byte when this node does not lead.
    ("M6 clear the leader timer flag for another leader",
     "    if is_next_proposer {\n        state.leader_timer_enabled = true;\n    }\n",
     "    state.leader_timer_enabled = is_next_proposer;\n"),
    ("M7 toggle the primary timer flag",
     "    state.primary_timer_enabled = true;\n",
     "    state.primary_timer_enabled = !state.primary_timer_enabled;\n"),
    ("M8 compare the last voted round with the old round for the vote delay",
     "    if !has_tc && state.last_voted_round != cert_round {",
     "    if !has_tc && state.last_voted_round != cur_round {"),
    ("M9 apply the vote delay with pacing off",
     "        let delay = if pacing { VOTE_PACING_DELAY_NANOS } else { 0 };",
     "        let delay = if pacing || true { VOTE_PACING_DELAY_NANOS } else { 0 };"),
    ("M10 treat a leap second like any other second",
     "    if frac >= 1_000_000_000 {\n        // A leap second",
     "    if false {\n        // A leap second"),
    ("M11 keep a year's date on its last ordinal",
     "    let next = if ordinal < days_in_year {",
     "    let next = if ordinal <= days_in_year {"),
    ("M12 skip the seed copy into an unset shared mark",
     "    if *shared == CertifiedMark::Unset {\n        *shared = seed;\n    }\n",
     ""),
    ("M13 update the shared mark without a seed",
     "    if seed == CertifiedMark::Unset {\n        return;\n    }\n",
     ""),
    # Round-2 review findings 1 and 2: the year rollover in packed_add_subsecond (A45..A50).
    ("M14 advance the low flag bits without the 1..7 wrap",
     "        let weekday = ((date & 7) - 1 + days_in_year) % 7 + 1;",
     "        let weekday = ((date & 7) + days_in_year) % 7;"),
    ("M15 use the Julian leap rule",
     "        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);",
     "        let leap = year % 4 == 0;"),
    ("M16 fall back on reaching the last valid year",
     "        if year > 262_142 {", "        if year >= 262_142 {"),
    ("M17 treat every year as common",
     "        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);",
     "        let leap = false;"),
    ("M18 force the low flag bits to 4 in leap years",
     "        let weekday = ((date & 7) - 1 + days_in_year) % 7 + 1;",
     "        let weekday = if leap { 4 } else { ((date & 7) - 1 + days_in_year) % 7 + 1 };"),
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
    original = MODEL.read_text(encoding="utf-8")
    log, status = [], 0
    try:
        code, out = run("baseline")
        log += out
        status |= code != 0
        for label, old, new in CONTROLS:
            if original.count(old) != 1:
                log.append(f"== {label}: statement not found once")
                status = 1
                continue
            MODEL.write_text(original.replace(old, new), encoding="utf-8")
            code, out = run(label)
            log += out
            status |= code == 0
    finally:
        MODEL.write_text(original, encoding="utf-8")
    print("\n".join(log))
    print("OK" if not status else "FAILED")
    return int(status)


if __name__ == "__main__":
    sys.exit(main())
