#!/usr/bin/env python3
"""RE-008 #3928: run node #115 deadline 0x3d66200 with its 365.25-day and 300-second constants and check add_seconds.

Review of 8b7dcd206, which made the self-undelegation lock in src/node115-staking/src/delegation.rs call
`cooldown_deadline(31_557_600, 0)`. That packet (RE-010-node115-token-delegate-lock-deadline) stubbed the deadline;
this one runs it. Offline and static: the ELF is read and authenticated, and tools/x86_115.py interprets 0x3d66200
with its three callees, f64 -> Duration 0x15ed960, NaiveTime::overflowing_add_signed 0x162a9a0 and
NaiveDate::add_days 0x16290d0. Nothing is stubbed and the binary is never executed.

The script re-derives every claim in README.md and records.json:
  * FDE extents of 0x3d66200, its callees and TokenDelegate 0x2c68bb0; the four relative slots; the constants
    31557600.0 (0x459058), 300.0 (0x458f40) and NaiveDateTime::MAX (0x4679d0);
  * that each of the six rel32 references to slot 0x64e7e88 is `call [rip]`, and what each site loads into xmm0;
  * the output of 0x3d66200 for every case, decoded from chrono's packed `yof` to days from CE;
  * instruction coverage of 0x3d66200;
  * that src/node115-staking/tests/cooldown_deadline_115.rs holds exactly these results;
  * five target controls that must each change a result, and a digest control.

    python3 research/work-items/RE-008-node115-cooldown-deadline-execution/verify.py           # check (seconds)
    python3 research/work-items/RE-008-node115-cooldown-deadline-execution/verify.py --write   # regenerate table, records
    python3 research/work-items/RE-008-node115-cooldown-deadline-execution/verify.py --cargo   # also run the Rust test
"""

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

import numpy as np

PACKET = pathlib.Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, RDI, RSI, SHA256, EvidenceError, Halt, Machine, decode, load_image,
)

DEADLINE, DEADLINE_END = 0x3D66200, 0x3D6631E
FUNCTIONS = {  # start: (end, role)
    0x3D66200: (0x3D6631E, "deadline: date + f64 seconds, NaiveDateTime::MAX on failure"),
    0x15ED960: (0x15EDB81, "f64 seconds -> Duration (secs, nanos)"),
    0x162A9A0: (0x162AB02, "chrono NaiveTime::overflowing_add_signed"),
    0x16290D0: (0x16292FC, "chrono NaiveDate::add_days"),
    0x2C68BB0: (0x2C68E80, "TokenDelegate front end"),
}
SLOTS = {0x64E7E88: 0x3D66200, 0x64E0F70: 0x15ED960, 0x64E0F78: 0x162A9A0, 0x64E0AA0: 0x16290D0}
CONSTANTS = {0x459058: (0x417E187E00000000, 31_557_600), 0x458F40: (0x4072C00000000000, 300)}
MAX_AT, MAX_WORDS, MAX_DAYS = 0x4679D0, (0x7FFFD6DE, 86_399, 999_999_999), 95_745_399
SITES = {  # call through slot 0x64e7e88: (function, xmm0 load, load source, bytes between load and call)
    0x2C68E40: (0x2C68BB0, 0x2C68E38, 0x459058, ""),
    0x55F3FE0: (0x55F3D50, 0x55F3FD8, 0x459058, ""),
    0x55F435D: (0x55F4020, 0x55F4355, 0x459058, ""),
    0x3C3CE4D: (0x3C3C260, 0x3C3CE45, 0x458F40, ""),
    0x3C3EB71: (0x3C3D480, 0x3C3EB5C, "[rax+0x348]", "488dbc24e0000000488d742450"),
    0x3C3EBE4: (0x3C3D480, 0x3C3EBCF, "[rcx+0x340]", "488dbc24e0000000488d742450"),
}
FIELD_LOADS = {"[rax+0x348]": "f30f7e8048030000", "[rcx+0x340]": "f30f7e8140030000"}
RUST_TEST = ROOT / "src" / "node115-staking" / "tests" / "cooldown_deadline_115.rs"
RECORDS = PACKET / "records.json"
IN, OUT = HEAP_BASE + 0x100, HEAP_BASE + 0x200
YEAR, UNJAIL = 31_557_600, 300
BILLION = 1_000_000_000
I32_MAX = (1 << 31) - 1


def require(condition, text):
    if not condition:
        raise SystemExit("verify failed: " + text)


# ----- chrono 0.4.38 packed dates (year << 13 | ordinal << 4 | flags) -----

def days_before(year):
    y = year - 1
    return y * 365 + y // 4 - y // 100 + y // 400


def is_leap(year):
    return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)


def flags(year):
    weekday = (days_before(year) - 1) % 7  # weekday of the previous 31 Dec, Monday = 0
    return (0 if is_leap(year) else 1) << 3 | (weekday or 7)


def encode(days):
    year = (days - 1) * 400 // 146_097 + 1
    while days_before(year) >= days:
        year -= 1
    while days_before(year + 1) < days:
        year += 1
    return (year << 13 | (days - days_before(year)) << 4 | flags(year)) & 0xFFFFFFFF


def decode_date(word):
    value = word - (1 << 32) if word & 0x80000000 else word
    year, ordinal = value >> 13, value >> 4 & 0x1FF
    require(value & 0xF == flags(year) and 1 <= ordinal <= 365 + is_leap(year), "output date %#x" % word)
    return days_before(year) + ordinal


MIN_DAYS = days_before(-262_143) + 1


# ----- cases -----

def stream(label):
    counter = 0
    while True:
        block = hashlib.sha256(b"RE-008 #3928 cooldown deadline 115|%s|%d" % (label.encode(), counter)).digest()
        counter += 1
        for at in range(0, 32, 8):
            yield int.from_bytes(block[at:at + 8], "little")


def cases():
    out = []
    y2016, y2025 = days_before(2017), days_before(2025) + 1
    for seconds in (YEAR, UNJAIL):
        tag = "year" if seconds == YEAR else "unjail"
        edge = 86_400 - 21_600 if seconds == YEAR else 86_400 - 300  # first second of day that rolls over
        span = 365 if seconds == YEAR else 0
        named = [
            ("2025_midnight", y2025, 0, 0),
            ("2025_last_nano", y2025 + 180, 86_399, 999_999_999),
            ("leap_2016_start", y2016, 86_399, BILLION),
            ("leap_2016_mid", y2016, 86_399, 1_500_000_000),
            ("leap_2016_last", y2016, 86_399, 1_999_999_999),
            ("leap_minute_59", y2025, 59, 1_250_000_000),
            ("ce_day_1", 1, 0, 0),
            ("year_0_dec_31", 0, 43_200, 5),
            ("min_date", MIN_DAYS, 0, 0),
            ("max_date_midnight", MAX_DAYS, 0, 0),
            ("max_date_last_nano", MAX_DAYS, 86_399, 999_999_999),
            ("near_max_stays", MAX_DAYS - span, edge - 1, 999_999_999),
            ("near_max_rolls_over", MAX_DAYS - span, edge, 0),
            ("near_max_leap_stays", MAX_DAYS - span, edge - 1, 1_700_000_000),
            ("day_before_rolls", MAX_DAYS - span - 1, 86_399, 999_999_999),
        ]
        for name, days, secs, frac in named:
            out.append({"name": "%s_%s" % (tag, name), "seconds": seconds, "days": days, "secs": secs, "frac": frac})
        words = stream(tag)
        for index in range(120):
            region = next(words) % 4
            if region == 0:
                days = days_before(2015) + 1 + next(words) % (days_before(2035) - days_before(2015))
            elif region == 1:
                days = MAX_DAYS - next(words) % 800
            elif region == 2:
                days = MIN_DAYS + next(words) % (MAX_DAYS - MIN_DAYS + 1)
            else:
                days = next(words) % 2001 - 1000
            secs = next(words) % 86_400
            kind = next(words) % 4
            frac = (next(words) % BILLION, 0, 999_999_999, None)[kind]
            if frac is None:  # chrono keeps a leap second only in the 59th second of a minute
                secs, frac = secs - secs % 60 + 59, BILLION + next(words) % BILLION
            out.append({"name": "%s_random_%03d" % (tag, index), "seconds": seconds, "days": days, "secs": secs,
                        "frac": frac})
    return out


def pre_8b7dcd206(days, secs, frac, seconds):
    """delegation::add_secs_saturating, the self-undelegation lock before 8b7dcd206."""
    total = secs + seconds
    new_days = days + total // 86_400
    if new_days > I32_MAX:
        return I32_MAX, 86_399, 999_999_999
    return new_days, total % 86_400, frac


# ----- interpretation -----

class Harness:
    def __init__(self, image, patches=None, data=None):
        machine = Machine(image, patches)
        machine.real = frozenset(start for start in FUNCTIONS if start not in (DEADLINE, 0x2C68BB0))
        relative = image.relative()
        for slot in (0x64E0F70, 0x64E0F78, 0x64E0AA0):
            machine.memory.statics[slot] = relative[slot]
        for address, bits in (data or {}).items():
            machine.memory.statics[address] = bits
        self.machine = machine

    def run(self, case, bits):
        machine = self.machine
        machine.memory.reset(0x1000)
        machine.memory.write(IN, 4, encode(case["days"]))
        machine.memory.write(IN + 4, 4, case["secs"])
        machine.memory.write(IN + 8, 4, case["frac"])
        machine.xmm[0] = bits
        result = machine.run(DEADLINE, {RDI: OUT, RSI: IN})
        require(result == OUT, "0x3d66200 did not return its output pointer")
        return (decode_date(machine.memory.read(OUT, 4)), machine.memory.read(OUT + 4, 4),
                machine.memory.read(OUT + 8, 4))


def interpret(image, patches=None, data=None, bump=0, stop_on_difference=None):
    harness = Harness(image, patches, data)
    results = []
    for case in cases():
        address = 0x459058 if case["seconds"] == YEAR else 0x458F40
        try:
            outcome = harness.run(case, CONSTANTS[address][0] + bump)
        except (Halt, EvidenceError, SystemExit) as error:
            outcome = "halt: %s" % error
        results.append(outcome)
        if stop_on_difference is not None and outcome != stop_on_difference[len(results) - 1]:
            break
    return results, harness


def sweep(image, start, end):
    def read(va, count):
        at = image.offset(va)
        return bytearray(image.blob[at:at + count])
    starts, va = [], start
    while va < end:
        starts.append(va)
        va += decode(read, va).size
    require(va == end, "linear sweep of %#x overran" % start)
    return starts


# ----- static facts -----

def rel32_target(image, at):
    return at + 4 + int.from_bytes(image.blob[image.offset(at):image.offset(at) + 4], "little", signed=True)


def static_facts(image):
    blob = image.blob
    relative = image.relative()
    facts = {"functions": {}, "slots": {}, "constants": {}, "sites": {}}
    for start, (end, role) in FUNCTIONS.items():
        require(image.fde_ends.get(start) == end, "FDE extent of %#x" % start)
        facts["functions"]["%#x" % start] = {"end": "%#x" % end, "size": end - start, "role": role}
    for slot, target in SLOTS.items():
        require(relative.get(slot) == target, "slot %#x" % slot)
        facts["slots"]["%#x" % slot] = "%#x" % target
    for address, (bits, seconds) in CONSTANTS.items():
        require(int.from_bytes(blob[address:address + 8], "little") == bits, "constant %#x" % address)
        facts["constants"]["%#x" % address] = {"bits": "%#018x" % bits, "seconds": seconds}
    words = tuple(int.from_bytes(blob[MAX_AT + 4 * i:MAX_AT + 4 * i + 4], "little") for i in range(3))
    require(words == MAX_WORDS and encode(MAX_DAYS) == MAX_WORDS[0], "NaiveDateTime::MAX at 0x4679d0")
    facts["constants"]["%#x" % MAX_AT] = {"words": ["%#x" % w for w in words], "days_from_ce": MAX_DAYS}
    require(decode_date(MAX_WORDS[0]) == MAX_DAYS, "date codec self-check")

    text = [section for section in image.sections if section["name"] == ".text"]
    require(len(text) == 1, ".text section")
    start, size = text[0]["address"], text[0]["size"]
    code = np.frombuffer(blob[image.offset(start):image.offset(start) + size], dtype=np.uint8)
    hits = []
    for phase in range(4):
        count = (len(code) - phase) // 4
        rel = code[phase:phase + 4 * count].view("<i4").astype(np.int64)
        at = start + phase + 4 * np.arange(count, dtype=np.int64)
        hits.extend(int(a) for a in at[at + 4 + rel == 0x64E7E88])
    sites = sorted(at - 2 for at in hits)
    require(sites == sorted(SITES), "references to slot 0x64e7e88: %s" % [hex(s) for s in sites])
    for site, (function, load, source, gap) in SITES.items():
        require(blob[image.offset(site):image.offset(site) + 2] == b"\xff\x15", "call [rip] at %#x" % site)
        start_fn = max(s for s in image.starts if s <= site)
        require(start_fn == function and site < image.fde_ends[function], "site %#x in %#x" % (site, function))
        raw = blob[image.offset(load):image.offset(load) + 8]
        if isinstance(source, int):
            require(raw[:4] == bytes.fromhex("f30f7e05") and rel32_target(image, load + 4) == source,
                    "movq xmm0,[rip] at %#x" % load)
        else:
            require(raw.hex() == FIELD_LOADS[source], "movq xmm0,%s at %#x" % (source, load))
        between = blob[image.offset(load + 8):image.offset(site)]
        require(between.hex() == gap, "instructions between %#x and %#x" % (load, site))
        facts["sites"]["%#x" % site] = {"function": "%#x" % function, "xmm0_load": "%#x" % load,
                                        "xmm0_source": source if isinstance(source, str) else "%#x" % source}
    return facts


CONTROLS = (  # name, code patches {address: (old, new)}, data overrides, constant bump
    ("leap_branch_never_taken_0x162a9cf", {0x162A9CF: (0x7C, 0xEB)}, None, 0),
    ("fraction_carry_bound_minus_one_0x162aa27", {0x162AA27: (0xFF, 0xFE)}, None, 0),
    ("range_check_always_fails_0x3d66299", {0x3D66299: (0x76, 0xEB)}, None, 0),
    ("max_fallback_seconds_86398", None, {MAX_AT: 0x7FFFD6DE | 86_398 << 32}, 0),
    ("constant_plus_one_ulp", None, None, 1),
)


def run_controls(image, results):
    outcome = {}
    for name, patches, data, bump in CONTROLS:
        for address, (old, _) in (patches or {}).items():
            require(image.blob[image.offset(address)] == old, "control site %#x" % address)
        code = {address: new for address, (_, new) in (patches or {}).items()}
        mutated, _ = interpret(image, code, data, bump, stop_on_difference=results)
        index = len(mutated) - 1
        require(mutated[index] != results[index], "control %s changed no result" % name)
        outcome[name] = {"first_changed_case": cases()[index]["name"], "expected": str(results[index]),
                         "mutated": str(mutated[index])}
    blob = bytearray(image.blob)
    blob[image.offset(DEADLINE + 0x10)] ^= 1
    require(hashlib.sha256(blob).hexdigest() != SHA256, "digest control")
    outcome["one_byte_image_change"] = "SHA-256 mismatch detected"
    return outcome


# ----- the Rust table -----

BEGIN, END = "// BEGIN GENERATED", "// END GENERATED"
ROW = re.compile(r'\(\s*"([^"]+)"\s*,\s*(\d+)\s*,\s*(-?\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(-?\d+)\s*,\s*(\d+)\s*,'
                 r'\s*(\d+)\s*,\s*(true|false)\s*,?\s*\)')

RUST_HEAD = '''//! Node #115 deadline `0x3d66200` against results interpreted from the target bytes
//! (a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301). The table is
//! written by research/work-items/RE-008-node115-cooldown-deadline-execution/verify.py
//! --write, which re-derives it from the ELF and rejects any edit. Each row is (name,
//! seconds, days from CE, second of day, nanos, expected days, seconds, nanos, whether
//! the pre-8b7dcd206 lock differs). 31_557_600 is the year that TokenDelegate
//! (`0x2c68e38`) and `0x55f3fd8`/`0x55f4355` load from `0x459058`; 300 is manual unjail
//! (`0x3c3ce45`, `0x458f40`).

use node115_staking::delegation::add_secs_saturating;
use node115_staking::jailing::JailingTime;

type Case = (&'static str, u32, i32, u32, u32, i32, u32, u32, bool);

'''

RUST_TAIL = '''

#[test]
fn add_seconds_matches_node115_deadline() {
    assert_eq!(CASES.len(), %(cases)d);
    for &(name, seconds, days, secs, nanos, end_days, end_secs, end_nanos, _) in CASES {
        let got = JailingTime::new(days, secs, nanos).add_seconds(seconds);
        assert_eq!(got, JailingTime::new(end_days, end_secs, end_nanos), "{name}");
    }
}

#[test]
fn whole_second_year_lock_differs_exactly_on_marked_rows() {
    let mut differing = 0;
    for &(name, seconds, days, secs, nanos, end_days, end_secs, end_nanos, marked) in CASES {
        if seconds != 31_557_600 {
            continue;
        }
        let old = add_secs_saturating(JailingTime::new(days, secs, nanos), 31_557_600);
        assert_eq!(
            old != JailingTime::new(end_days, end_secs, end_nanos),
            marked,
            "{name}"
        );
        differing += usize::from(marked);
    }
    assert_eq!(differing, %(differing)d);
}
'''


def render_rust(rows, differing):
    lines = ["#[rustfmt::skip]", "const CASES: &[Case] = &["]
    for row in rows:
        days, secs, frac = row["expected"]
        lines.append('    ("%s", %d, %d, %d, %d, %d, %d, %d, %s),' % (
            row["name"], row["seconds"], row["days"], row["secs"], row["frac"], days, secs, frac,
            str(row["pre_8b7dcd206_differs"]).lower()))
    lines.append("];")
    return (RUST_HEAD + BEGIN + "\n" + "\n".join(lines) + "\n" + END
            + RUST_TAIL % {"cases": len(rows), "differing": differing})


def parse_rust(text):
    require(text.count(BEGIN) == 1 and text.count(END) == 1, "generated markers")
    block = text.split(BEGIN)[1].split(END)[0]
    rows = []
    for match in ROW.finditer(block):
        name, seconds, days, secs, frac, e_days, e_secs, e_frac, marked = match.groups()
        rows.append({"name": name, "seconds": int(seconds), "days": int(days), "secs": int(secs), "frac": int(frac),
                     "expected": (int(e_days), int(e_secs), int(e_frac)), "pre_8b7dcd206_differs": marked == "true"})
    require(len(rows) == len(re.findall(r'\(\s*"', block)), "unparsed Rust rows")
    return rows


def rustfmt(path):
    tool = shutil.which("rustfmt")
    if tool:
        subprocess.run([tool, "--edition", "2024", str(path)], check=True)


def cargo_test():
    result = subprocess.run(["cargo", "test", "--offline", "--locked", "--manifest-path",
                             str(ROOT / "src" / "node115-staking" / "Cargo.toml"), "--test", "cooldown_deadline_115"],
                            capture_output=True, text=True,
                            env=dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target" / "node115-staking")))
    print(result.stdout[-1500:])
    require(result.returncode == 0, "cargo test failed:\n" + result.stderr[-3000:])


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="regenerate the Rust table and records.json")
    parser.add_argument("--cargo", action="store_true", help="also run the generated Rust test")
    args = parser.parse_args()

    image = load_image()
    facts = static_facts(image)
    table = cases()
    require(len({case["name"] for case in table}) == len(table) == 270, "case names")
    for case in table:
        require(decode_date(encode(case["days"])) == case["days"], "codec round trip %d" % case["days"])
    results, harness = interpret(image)
    halts = [(case["name"], result) for case, result in zip(table, results) if isinstance(result, str)]
    require(not halts, "interpretation stopped: %r" % halts[:3])

    starts = sweep(image, DEADLINE, DEADLINE_END)
    seen = harness.machine.seen
    missed = [va for va in starts if va not in seen]
    coverage = {"0x3d66200": {"instructions": len(starts), "executed": len(starts) - len(missed),
                              "not_executed": ["%#x" % va for va in missed]}}
    for start, (end, _) in FUNCTIONS.items():
        if start not in (DEADLINE, 0x2C68BB0):
            coverage["%#x_executed_instructions" % start] = len([va for va in seen if start <= va < end])

    rows, differing = [], 0
    for case, result in zip(table, results):
        old = pre_8b7dcd206(case["days"], case["secs"], case["frac"], case["seconds"])
        marked = case["seconds"] == YEAR and old != result
        differing += marked
        rows.append(dict(case, expected=result, pre_8b7dcd206_differs=marked))
    overflow = [row for row in rows if row["days"] + (row["secs"] + row["seconds"]) // 86_400 > MAX_DAYS]
    require(all(row["expected"] == (MAX_DAYS,) + MAX_WORDS[1:] for row in overflow), "MAX fallback rows")
    require(all(row["expected"][0] <= MAX_DAYS for row in rows), "a result beyond NaiveDate::MAX")
    fallback = [row["name"] for row in overflow]
    leap = [row["name"] for row in rows if row["frac"] >= BILLION]
    require(all(row["expected"][2] < BILLION for row in rows if row["frac"] >= BILLION),
            "a leap input stayed in its leap second")
    require(fallback and leap and differing, "case classes")
    marked = {row["name"] for row in rows if row["pre_8b7dcd206_differs"]}
    require(marked == {name for name in fallback + leap if name.startswith("year_")}, "pre-8b7dcd206 divergence set")
    controls = run_controls(image, results)

    records = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": SHA256, "size": len(image.blob)},
        "reviewed_commit": "8b7dcd206",
        "static": facts,
        "interpreter": "tools/x86_115.py Machine; 0x3d66200 and its three callees run; nothing stubbed",
        "coverage": coverage,
        "cases": {"total": len(rows), "year": sum(r["seconds"] == YEAR for r in rows),
                  "unjail": sum(r["seconds"] == UNJAIL for r in rows)},
        "max_fallback_cases": fallback,
        "leap_second_inputs": leap,
        "pre_8b7dcd206_differs": sorted(marked),
        "results_sha256": hashlib.sha256(json.dumps([[r["name"], list(r["expected"])] for r in rows], sort_keys=True)
                                         .encode()).hexdigest(),
        "controls": controls,
        "rows": [{"name": r["name"], "seconds": r["seconds"], "days": r["days"], "secs": r["secs"],
                  "frac": r["frac"], "expected": list(r["expected"]),
                  "pre_8b7dcd206_differs": r["pre_8b7dcd206_differs"]} for r in rows],
    }

    if args.write:
        RUST_TEST.write_text(render_rust(rows, differing))
        rustfmt(RUST_TEST)
        RECORDS.write_text(json.dumps(records, indent=1, sort_keys=True) + "\n")
    parsed = parse_rust(RUST_TEST.read_text())
    expected_rows = [{key: row[key] for key in ("name", "seconds", "days", "secs", "frac", "expected",
                                                "pre_8b7dcd206_differs")} for row in rows]
    require(parsed == expected_rows, "the Rust table differs from the interpreted results")
    require("assert_eq!(CASES.len(), %d);" % len(rows) in RUST_TEST.read_text()
            and "assert_eq!(differing, %d);" % differing in RUST_TEST.read_text(), "Rust test counts")
    require(json.loads(RECORDS.read_text()) == records, "records.json differs from the re-derived records")

    print(json.dumps({key: records[key] for key in ("cases", "coverage", "max_fallback_cases",
                                                    "pre_8b7dcd206_differs", "results_sha256")}, indent=1, sort_keys=True))
    print("controls:", ", ".join("%s -> %s" % (name, value.get("first_changed_case", value) if isinstance(value, dict)
                                               else value) for name, value in controls.items()))
    print("ok: %d cases interpreted; the Rust table and records.json match; %d year rows differ from the "
          "pre-8b7dcd206 lock" % (len(rows), differing))
    if args.cargo:
        cargo_test()
        print("ok: JailingTime::add_seconds reproduces all %d interpreted results" % len(rows))


if __name__ == "__main__":
    main()
