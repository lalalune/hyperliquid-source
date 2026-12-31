#!/usr/bin/env python3
"""RE-008 #3928: interpret node #115 `reward_rate_per_step` (0x3c38360) and its stake sum (0x434f110) on the target bytes.

Offline and static. The ELF is read and authenticated; the instructions of 0x3c38360, of the checked stake fold 0x434f110 and of
the B-tree iterator 0x37c2ef0 are interpreted by the shared tools/x86_115.py machine. The binary is never executed. The only
stubbed call is the epoch-snapshot lookup 0x3be6f50, which returns the test map. One instruction the shared decoder does not
cover, `sqrtsd xmm0,xmm0` at 0x3c3850d, is decoded here after its four bytes are checked and evaluated with IEEE sqrt.

The script re-derives every claim in README.md and records.json:
  * FDE extents of the three interpreted functions, the rel32/RELATIVE reference census of 0x3c38360 and 0x434f110,
    the rodata constants the curve loads, and the sqrtsd bytes;
  * the result of 0x3c38360 (RAX tag and XMM0 bits) for every case, over VecDeque, wrapped VecDeque, one-leaf and
    two-level B-tree maps;
  * instruction coverage of 0x3c38360 and 0x434f110;
  * that the case table in src/node115-staking/tests/reward_rate_115.rs equals the interpreted results;
  * six target-side controls (four code patches, two constant overrides) that must each change a result, and a
    digest control.

    python3 research/work-items/RE-008-node115-reward-rate-emulation/verify.py            # check (about 1 min)
    python3 research/work-items/RE-008-node115-reward-rate-emulation/verify.py --write    # regenerate table and records
    python3 research/work-items/RE-008-node115-reward-rate-emulation/verify.py --cargo    # also run the Rust test
    python3 research/work-items/RE-008-node115-reward-rate-emulation/verify.py --rust-controls  # Rust mutants must fail
"""

import argparse
import hashlib
import json
import math
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile

PACKET = pathlib.Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402
from x86_115 import (  # noqa: E402
    HEAP_BASE, MASK, RAX, RDI, RDX, RSI, SHA256, EvidenceError, Halt, Insn, Machine, decode, load_image, to_bits,
    to_float,
)

RATE, RATE_END = 0x3C38360, 0x3C3854E
SUM, SUM_END = 0x434F110, 0x434F28C
BTNEXT, BTNEXT_END = 0x37C2EF0, 0x37C3118
LOOKUP = 0x3BE6F50
SQRT_AT, SQRT_BYTES = 0x3C3850D, bytes.fromhex("f20f51c0")
RUST_TEST = ROOT / "src" / "node115-staking" / "tests" / "reward_rate_115.rs"
RECORDS = PACKET / "records.json"
CONSTANTS = {  # address: (bits, meaning)
    0x459010: (0x7FF0000000000000, "+inf, compared with step_secs and steps_per_year"),
    0x459058: (0x417E187E00000000, "31557600.0 seconds per year"),
    0x459A60: (0x408F400000000000, "1000.0 ms per second"),
    0x4596B0: (0x3F8EB851EB851EB8, "0.015 floor and numerator"),
    0x459420: (0xBFE0000000000000, "-0.5 quadratic coefficient"),
}
U64_TO_F64 = {0x451210: "43300000 45300000 (exponent words)", 0x450170: "2^52, 2^84 (bias pair)"}

SELF = HEAP_BASE + 0x1000
VALUE = HEAP_BASE + 0x2000
ROWS = HEAP_BASE + 0x3000
NODES = HEAP_BASE + 0x10000
KEY_POINTER = HEAP_BASE + 0x100
HEAP_USED = 0x20000
EPOCH = 0x5EED
SENTINEL = 1 << 63
LEAF, INTERNAL = 0x198, 0x1F8
U64_MAX = (1 << 64) - 1


class RateMachine(Machine):
    """The shared machine plus scalar sqrtsd (F2 0F 51), absent from the shared decoder; used at one checked site."""

    def step_vector(self, row, op):
        if op == "sqrtsd":
            bits = self.low(row.b)
            value = to_float(bits)
            if value != value:
                result = bits | 1 << 51
            elif value < 0:
                result = 0xFFF8000000000000
            else:
                result = to_bits(math.sqrt(value))
            self.set_low(row.a[1], result)
            return
        super().step_vector(row, op)


def sqrt_row():
    return Insn(SQRT_AT, 4, "sqrtsd", ("x", 0), ("x", 0), 8)


class Harness:
    def __init__(self, image, patches=None, data=None):
        machine = RateMachine(image, patches)
        if bytes(machine.read_code(SQRT_AT, 4)) == SQRT_BYTES:
            machine.cache[SQRT_AT] = sqrt_row()
        machine.real = frozenset((SUM, BTNEXT))
        machine.calls[LOOKUP] = self.on_lookup
        for address, bits in (data or {}).items():
            machine.memory.statics[address] = bits
        self.machine = machine
        self.case = None
        self.lookups = 0

    def on_lookup(self, machine):
        regs = machine.regs
        if regs[RDI] != SELF + 0x48 or regs[RSI] != EPOCH:
            raise Halt("lookup arguments %#x %#x" % (regs[RDI], regs[RSI]))
        self.lookups += 1
        present = self.case["present"]
        regs[RAX] = KEY_POINTER if present else 0
        regs[RDX] = VALUE if present else 0
        machine.keep_rdx = True

    def node(self, address, entries, parent=0, index=0, edges=None):
        memory = self.machine.memory
        memory.put_bytes(address, b"\xa5" * (INTERNAL if edges else LEAF))
        for slot, (key, stake) in enumerate(entries):
            memory.write(address + 16 * slot, 8, 0x7171)
            memory.write(address + 16 * slot + 8, 8, stake)
            memory.put_bytes(address + 0xB8 + 20 * slot, key)
        memory.write(address + 0xB0, 8, parent)
        memory.write(address + 0x194, 2, index)
        memory.write(address + 0x196, 2, len(entries))
        for slot, edge in enumerate(edges or ()):
            memory.write(address + 0x198 + 8 * slot, 8, edge)

    def layout(self, case):
        memory = self.machine.memory
        stakes, kind = case["stakes"], case["layout"]
        keys = [bytes([index + 1]) * 20 for index in range(len(stakes))]
        if kind in ("deque", "wrap"):
            cap = max(len(stakes), 1) if kind == "deque" else len(stakes) + 2
            head = 0 if kind == "deque" else cap - 1
            for index, stake in enumerate(stakes):
                row = ROWS + 40 * ((head + index) % cap)
                memory.put_bytes(row, keys[index] + b"\0" * 4)
                memory.write(row + 0x18, 8, 0x5151)
                memory.write(row + 0x20, 8, stake)
            header = (cap, ROWS, head, len(stakes))
        elif kind == "tree0":
            if stakes:
                self.node(NODES, list(zip(keys, stakes)))
            header = (SENTINEL, NODES if stakes else 0, 0, len(stakes))
        else:  # tree1: root key between two leaves (stakes[0] and stakes[2:] in the leaves, stakes[1] at the root)
            left, right = NODES + 0x1000, NODES + 0x2000
            pairs = list(zip(keys, stakes))
            self.node(left, pairs[:1], parent=NODES, index=0)
            self.node(right, pairs[2:], parent=NODES, index=1)
            self.node(NODES, pairs[1:2], edges=(left, right))
            header = (SENTINEL, NODES, 1, len(stakes))
        for offset, word in zip((0x10, 0x18, 0x20, 0x28), header):
            memory.write(VALUE + offset, 8, word)

    def run(self, case):
        machine = self.machine
        machine.memory.reset(HEAP_USED)
        self.case = case
        self.lookups = 0
        machine.memory.write(SELF + 0x80, 8, EPOCH)
        machine.memory.write(SELF + 0x2B8, 8, case["period"])
        self.layout(case)
        machine.xmm[0] = X.POISON
        tag = machine.run(RATE, {RDI: SELF, RSI: int(case["enabled"]), RDX: case["supply"]})
        if self.lookups != 1:
            raise Halt("lookup count %d" % self.lookups)
        if tag == 0:
            return None
        if tag != 1:
            raise Halt("unexpected tag %#x" % tag)
        return machine.xmm[0] & MASK[8]


def words(label):
    counter = 0
    while True:
        block = hashlib.sha256(b"RE-008 #3928 reward rate 115|%s|%d" % (label.encode(), counter)).digest()
        counter += 1
        for at in range(0, 32, 8):
            yield int.from_bytes(block[at:at + 8], "little")


def pick(source, kind):
    value = next(source)
    if kind == 0:
        return value
    if kind == 1:
        return value >> (next(source) % 64)
    if kind == 2:
        return value % 1000
    if kind == 3:
        return 1 << (next(source) % 64)
    if kind == 4:
        return U64_MAX - value % 3
    return 10 ** (next(source) % 20)


def case(name, stakes, supply=1_000_000, period=60_000, present=True, enabled=True, layout="deque"):
    return {"name": name, "present": present, "enabled": enabled, "supply": supply, "period": period,
            "stakes": list(stakes), "layout": layout}


def cases():
    named = [
        case("absent", [5], present=False),
        case("absent_disabled", [5], present=False, enabled=False),
        case("disabled", [360_000], enabled=False),
        case("disabled_overflow", [U64_MAX, 1], enabled=False),
        case("supply_zero", [360_000], supply=0),
        case("supply_zero_empty", [], supply=0),
        case("empty_deque", []),
        case("empty_tree", [], layout="tree0"),
        case("zero_stakes", [0, 0, 0]),
        case("zero_stakes_tree", [0, 0, 0], layout="tree1"),
        case("overflow_deque", [U64_MAX, 1]),
        case("overflow_wrap", [1 << 63, 7, 1 << 63], layout="wrap"),
        case("overflow_tree1", [1 << 63, 0, 1 << 63], layout="tree1"),
        case("max_total_tree0", [1 << 63, (1 << 63) - 1], layout="tree0"),
        case("period_zero", [360_000], period=0),
        case("period_zero_zero_stake", [0], period=0),
        case("period_one", [360_000], period=1),
        case("period_max", [360_000], period=U64_MAX),
        case("ratio_one", [1], supply=1),
        case("ratio_above_one", [3], supply=2),
        case("floor_exact", [225]),
        case("floor_below", [224]),
        case("floor_above", [226]),
        case("huge_ratio", [U64_MAX], supply=1),
        case("tiny_ratio", [1], supply=U64_MAX),
        case("wrap_four", [10, 20, 30, 40], layout="wrap"),
        case("tree0_eleven", list(range(1, 12)), layout="tree0"),
        case("tree1_five", [100_000, 100_000, 100_000, 60_000, 0], layout="tree1"),
        case("doc_36_percent", [360_000]),
        case("doc_floor_year_step", [1], period=31_557_600_000),
    ]
    source = words("cases")
    generated = []
    for index in range(220):
        count = next(source) % 12
        kind = next(source) % 6
        stakes = [pick(source, kind if next(source) % 3 else 2) >> (next(source) % 8) for _ in range(count)]
        supply = pick(source, next(source) % 6)
        period = [0, 1, 999, 1000, 60_000, 86_400_000, U64_MAX, next(source) >> (next(source) % 64)][next(source) % 8]
        present = next(source) % 13 != 0
        enabled = next(source) % 7 != 0
        layout = ("deque", "wrap", "tree0", "tree1")[index % 4]
        if layout == "wrap" and count < 2:
            layout = "deque"
        if layout == "tree1" and count < 3:
            layout = "tree0"
        generated.append(case("r%03d" % index, stakes, supply, period, present, enabled, layout))
    return named + generated


def interpret(image, patches=None, data=None, stop_on_difference=None):
    harness = Harness(image, patches, data)
    results = []
    for row in cases():
        try:
            outcome = harness.run(row)
        except (Halt, EvidenceError) as error:
            outcome = "halt: %s" % error
        results.append(outcome)
        if stop_on_difference is not None and outcome != stop_on_difference[len(results) - 1]:
            return results, harness
    return results, harness


def require(condition, text):
    if not condition:
        raise SystemExit("verify failed: " + text)


def static_facts(image):
    blob = image.blob
    facts = {}
    for name, start, end in (("rate", RATE, RATE_END), ("sum", SUM, SUM_END), ("btree_next", BTNEXT, BTNEXT_END)):
        require(image.fde_ends.get(start) == end, "FDE extent of %s" % name)
        body = blob[image.offset(start):image.offset(start) + end - start]
        facts[name] = {"start": "%#x" % start, "end": "%#x" % end, "size": end - start,
                       "sha256": hashlib.sha256(body).hexdigest()}
    require(blob[image.offset(SQRT_AT):image.offset(SQRT_AT) + 4] == SQRT_BYTES, "sqrtsd bytes")
    facts["sqrtsd"] = {"va": "%#x" % SQRT_AT, "bytes": SQRT_BYTES.hex()}
    constants = {}
    for address, (bits, meaning) in CONSTANTS.items():
        actual = struct.unpack_from("<Q", blob, image.offset(address))[0]
        require(actual == bits, "constant at %#x" % address)
        constants["%#x" % address] = {"bits": "%#018x" % bits, "value": repr(to_float(bits)), "meaning": meaning}
    for address, meaning in U64_TO_F64.items():
        constants["%#x" % address] = {"bytes": blob[image.offset(address):image.offset(address) + 16].hex(),
                                      "meaning": meaning}
    facts["constants"] = constants
    facts["references"] = reference_census(image, (RATE, SUM))
    require(facts["references"]["%#x" % RATE] == {"rel32": ["call 0x422c371"], "relative": []}, "0x3c38360 references")
    require(facts["references"]["%#x" % SUM] == {"rel32": ["call 0x3c38460"], "relative": []}, "0x434f110 references")
    return facts


def reference_census(image, targets):
    """Every E8/E9 rel32 in .text that lands on a target, and every R_X86_64_RELATIVE word whose addend is a target."""
    import numpy as np
    text = image.named[".text"]
    base, offset, size = text["address"], text["offset"], text["size"]
    data = np.frombuffer(image.blob, dtype=np.uint8, count=size, offset=offset)
    opcode = np.nonzero((data[:-5] == 0xE8) | (data[:-5] == 0xE9))[0]
    rel = data[opcode + 1].astype(np.int64) | data[opcode + 2].astype(np.int64) << 8 | \
        data[opcode + 3].astype(np.int64) << 16 | data[opcode + 4].astype(np.int64) << 24
    rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
    destination = base + opcode + 5 + rel
    relative = image.relative()
    census = {}
    for target in targets:
        hits = ["%s %#x" % ("call" if data[p] == 0xE8 else "jmp", base + int(p)) for p in opcode[destination == target]]
        census["%#x" % target] = {"rel32": hits,
                                  "relative": sorted("%#x" % slot for slot, addend in relative.items() if addend == target)}
    return census


def sweep(image, start, end):
    """Instruction starts of [start, end) by linear decode; the checked sqrtsd site uses the local row."""
    def read(va, count):
        at = image.offset(va)
        return bytearray(image.blob[at:at + count])
    starts, va = [], start
    while va < end:
        starts.append(va)
        va += 4 if va == SQRT_AT else decode(read, va).size
    require(va == end, "linear sweep of %#x overran" % start)
    return starts


CONTROLS = (  # name, code patches, data overrides
    ("maxsd_to_minsd_0x3c3851b", {0x3C3851B: 0x5D}, None),
    ("and_to_or_0x3c3846b", {0x3C3846B: 0x08}, None),
    ("steps_inf_test_inverted_0x3c38507", {0x3C38507: 0x74}, None),
    ("deque_carry_test_inverted_0x434f18c", {0x434F18D: 0x83}, None),
    ("floor_constant_plus_one_ulp", None, {0x4596B0: 0x3F8EB851EB851EB9}),
    ("coefficient_minus_quarter", None, {0x459420: 0xBFD0000000000000}),
)


def expected_bytes(image, address, old):
    return image.blob[image.offset(address)] == old


def run_controls(image, results):
    originals = {0x3C3851B: 0x5F, 0x3C3846B: 0x20, 0x3C38507: 0x75, 0x434F18D: 0x82}
    for address, old in originals.items():
        require(expected_bytes(image, address, old), "control site %#x" % address)
    outcome = {}
    for name, patches, data in CONTROLS:
        mutated, _ = interpret(image, patches, data, stop_on_difference=results)
        index = len(mutated) - 1
        changed = mutated[index] != results[index]
        require(changed, "control %s changed no result" % name)
        outcome[name] = {"first_changed_case": cases()[index]["name"], "expected": render(results[index]),
                         "mutated": render(mutated[index])}
    blob = bytearray(image.blob)
    blob[image.offset(RATE + 0x10)] ^= 1
    require(hashlib.sha256(blob).hexdigest() != SHA256, "digest control")
    outcome["one_byte_image_change"] = "SHA-256 mismatch detected"
    return outcome


def render(result):
    if result is None:
        return "None"
    if isinstance(result, str):
        return result
    return "%#018x (%r)" % (result, to_float(result))


# ----- the Rust table -----

BEGIN, END = "// BEGIN GENERATED", "// END GENERATED"
ROW = re.compile(r'\(\s*"([^"]+)"\s*,\s*(true|false)\s*,\s*(true|false)\s*,\s*(0x[0-9a-f_]+)\s*,\s*(0x[0-9a-f_]+)\s*,\s*'
                 r'&\[([^\]]*)\]\s*,\s*(None|Some\(\s*(0x[0-9a-f_]+)\s*\))\s*,?\s*\)')


def rust_rows(table, results):
    lines = ["#[rustfmt::skip]", "const CASES: &[Case] = &["]
    for row, result in zip(table, results):
        stakes = ", ".join("%#x" % value for value in row["stakes"])
        expected = "None" if result is None else "Some(%#018x)" % result
        lines.append('    ("%s", %s, %s, %#x, %#x, &[%s], %s),' % (
            row["name"], str(row["present"]).lower(), str(row["enabled"]).lower(), row["supply"], row["period"],
            stakes, expected))
    lines.append("];")
    return "\n".join(lines)


RUST_HEAD = '''//! Node #115 `reward_rate_per_step` (`0x3c38360`) and its checked stake sum
//! (`0x434f110`) against results interpreted from the target bytes
//! (a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//! The table is written by
//! research/work-items/RE-008-node115-reward-rate-emulation/verify.py --write,
//! which re-derives it from the ELF and rejects any edit. Each row is
//! (name, epoch stakes present, rewards enabled, reference supply, reward period ms,
//! stakes, expected): `None` is RAX 0, `Some(bits)` is RAX 1 with XMM0 bits.

use node115_staking::rewards::{checked_epoch_stake_total, reward_rate_per_step};

type Case = (&'static str, bool, bool, u64, u64, &'static [u64], Option<u64>);

'''

RUST_TAIL = '''

#[test]
fn reward_rate_matches_node115_interpretation() {
    assert_eq!(CASES.len(), 250);
    for &(name, present, enabled, supply, period_ms, stakes, expected) in CASES {
        let total = checked_epoch_stake_total(stakes.iter().copied());
        let got = reward_rate_per_step(present, enabled, total, supply, period_ms).map(f64::to_bits);
        assert_eq!(got, expected, "{name}");
    }
}

#[test]
fn zero_stake_total_reaches_the_floor_and_overflow_returns_zero() {
    // 0x434f110 returns Some(0) for an empty map; 0x3c38360 then uses x = 1.
    let steps_per_year = 31_557_600.0 / 60.0;
    assert_eq!(
        reward_rate_per_step(true, true, checked_epoch_stake_total([]), 1_000, 60_000),
        Some(0.5 / steps_per_year)
    );
    // An overflowing sum fails the `and cl, al` gate at 0x3c3846b.
    assert_eq!(
        reward_rate_per_step(true, true, checked_epoch_stake_total([u64::MAX, 1]), 1_000, 60_000),
        Some(0.0)
    );
}
'''


def render_rust(table, results):
    return RUST_HEAD + BEGIN + "\n" + rust_rows(table, results) + "\n" + END + RUST_TAIL


def parse_rust(text):
    require(text.count(BEGIN) == 1 and text.count(END) == 1, "generated markers in %s" % RUST_TEST.name)
    block = text.split(BEGIN, 1)[1].split(END, 1)[0]
    rows = []
    for match in ROW.finditer(block):
        name, present, enabled, supply, period, stakes, _, bits = match.groups()
        values = [int(item.replace("_", ""), 16) for item in stakes.replace("\n", " ").split(",") if item.strip()]
        rows.append({"name": name, "present": present == "true", "enabled": enabled == "true",
                     "supply": int(supply.replace("_", ""), 16), "period": int(period.replace("_", ""), 16),
                     "stakes": values, "expected": None if bits is None else int(bits.replace("_", ""), 16)})
    require(len(rows) == len(re.findall(r'\(\s*"', block)), "unparsed rows in the generated table")
    return rows


def rustfmt(path):
    tool = shutil.which("rustfmt")
    if tool:
        subprocess.run([tool, "--edition", "2024", str(path)], check=True)


# ----- Rust-side controls -----

MUTANTS = (
    ("zero_total_shortcut", "src/rewards.rs",
     "Some(total) if rewards_enabled && reference_supply_wei != 0 => total,",
     "Some(total) if rewards_enabled && reference_supply_wei != 0 && total != 0 => total,"),
    ("saturating_sum", "src/rewards.rs",
     "stakes.into_iter().try_fold(0_u64, u64::checked_add)",
     "Some(stakes.into_iter().fold(0_u64, u64::saturating_add))"),
    ("no_floor", "src/rewards.rs",
     "let denom = ratio.sqrt().max(EMISSION_BASE_FACTOR);",
     "let denom = ratio.sqrt();"),
    ("reciprocal_steps", "src/rewards.rs",
     "Some(annual_rate / steps_per_year)",
     "Some(annual_rate * (1.0 / steps_per_year))"),
)


def rust_controls():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    outcome = {}
    target = work / "target" / "re008-reward-rate"
    with tempfile.TemporaryDirectory(dir=work, prefix="re008-rate.") as tmp:
        tmp = pathlib.Path(tmp)
        for crate in sorted((ROOT / "src").glob("node115-*")):
            if crate.name != "node115-staking":
                os.symlink(crate, tmp / crate.name)
        for name, relative, old, new in MUTANTS:
            candidate = tmp / "node115-staking"
            if candidate.exists():
                shutil.rmtree(candidate)
            shutil.copytree(ROOT / "src" / "node115-staking", candidate,
                            ignore=shutil.ignore_patterns("target"))
            source = candidate / relative
            text = source.read_text()
            require(text.count(old) == 1, "mutant %s anchor" % name)
            source.write_text(text.replace(old, new))
            result = subprocess.run(
                ["cargo", "test", "--offline", "--locked", "--quiet", "--manifest-path", str(candidate / "Cargo.toml"),
                 "--test", "reward_rate_115"],
                capture_output=True, text=True, env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
            failed = [line for line in result.stdout.splitlines() + result.stderr.splitlines() if "panicked" in line
                      or "left:" in line or "right:" in line or line.startswith("error")]
            require(result.returncode != 0, "Rust mutant %s passed the target table" % name)
            outcome[name] = {"exit": result.returncode, "first_lines": failed[:4]}
            print("rust mutant %-20s exit %d  %s" % (name, result.returncode, " | ".join(failed[:3])))
    return outcome


def cargo_test():
    result = subprocess.run(["cargo", "test", "--offline", "--locked", "--manifest-path",
                             str(ROOT / "src" / "node115-staking" / "Cargo.toml"), "--test", "reward_rate_115"],
                            capture_output=True, text=True,
                            env=dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target" / "node115-staking")))
    print(result.stdout[-1500:])
    require(result.returncode == 0, "cargo test failed:\n" + result.stderr[-3000:])


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="regenerate the Rust table and records.json")
    parser.add_argument("--cargo", action="store_true", help="also run the generated Rust test")
    parser.add_argument("--rust-controls", action="store_true", help="Rust mutants must fail the generated test")
    args = parser.parse_args()

    image = load_image()
    facts = static_facts(image)
    table = cases()
    require(len({row["name"] for row in table}) == len(table) == 250, "case names")
    results, harness = interpret(image)
    halts = [(row["name"], result) for row, result in zip(table, results) if isinstance(result, str)]
    require(not halts, "interpretation stopped: %r" % halts[:3])

    seen = harness.machine.seen
    coverage = {}
    for name, start, end in (("rate", RATE, RATE_END), ("sum", SUM, SUM_END)):
        starts = sweep(image, start, end)
        missed = [va for va in starts if va not in seen]
        coverage[name] = {"instructions": len(starts), "executed": len(starts) - len(missed),
                          "not_executed": ["%#x" % va for va in missed]}
    coverage["btree_next_executed"] = len([va for va in seen if BTNEXT <= va < BTNEXT_END])

    classes = {"none": 0, "zero": 0, "inf": 0, "finite_positive": 0}
    for result in results:
        if result is None:
            classes["none"] += 1
        elif result == 0:
            classes["zero"] += 1
        elif result == 0x7FF0000000000000:
            classes["inf"] += 1
        else:
            require(0 < to_float(result) < math.inf, "unexpected result class %#x" % result)
            classes["finite_positive"] += 1
    zero_total = [row["name"] for row in table
                  if row["present"] and row["enabled"] and row["supply"] and sum(row["stakes"]) == 0]
    require(all(results[[r["name"] for r in table].index(name)] not in (None, 0) for name in zero_total),
            "a zero stake total gave a zero rate")
    overflow = [row["name"] for row, result in zip(table, results)
                if row["present"] and row["enabled"] and sum(row["stakes"]) > U64_MAX]
    require(all(results[[r["name"] for r in table].index(name)] == 0 for name in overflow), "overflow rows")
    controls = run_controls(image, results)

    rows = [dict(row, expected=result) for row, result in zip(table, results)]
    records = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": SHA256, "size": len(image.blob)},
        "functions": facts,
        "interpreter": "tools/x86_115.py Machine; local sqrtsd at 0x3c3850d; stub 0x3be6f50 only",
        "coverage": coverage,
        "cases": len(rows),
        "layouts": {kind: sum(row["layout"] == kind for row in table) for kind in ("deque", "wrap", "tree0", "tree1")},
        "result_classes": classes,
        "zero_total_cases_all_nonzero": zero_total,
        "overflow_cases": overflow,
        "results_sha256": hashlib.sha256(json.dumps(
            [[row["name"], row["expected"]] for row in rows], sort_keys=True).encode()).hexdigest(),
        "controls": controls,
        "rows": [{"name": row["name"], "present": row["present"], "enabled": row["enabled"],
                  "supply": "%#x" % row["supply"], "period_ms": "%#x" % row["period"],
                  "layout": row["layout"], "stakes": ["%#x" % value for value in row["stakes"]],
                  "expected": "None" if row["expected"] is None else "%#018x" % row["expected"]} for row in rows],
    }

    if args.write:
        RUST_TEST.write_text(render_rust(table, results))
        rustfmt(RUST_TEST)
        RECORDS.write_text(json.dumps(records, indent=1, sort_keys=True) + "\n")
    parsed = parse_rust(RUST_TEST.read_text())
    expected_rows = [{"name": row["name"], "present": row["present"], "enabled": row["enabled"],
                      "supply": row["supply"], "period": row["period"], "stakes": row["stakes"],
                      "expected": row["expected"]} for row in rows]
    require(parsed == expected_rows, "the Rust table differs from the interpreted results")
    require(json.loads(RECORDS.read_text()) == records, "records.json differs from the re-derived records")

    print(json.dumps({key: records[key] for key in ("cases", "layouts", "result_classes", "coverage",
                                                    "zero_total_cases_all_nonzero", "results_sha256")}, indent=1, sort_keys=True))
    for name, value in controls.items():
        print("control %-38s %s" % (name, value if isinstance(value, str) else
                                    "first change at %(first_changed_case)s: %(expected)s -> %(mutated)s" % value))
    if args.cargo:
        cargo_test()
    if args.rust_controls:
        rust_controls()
    print("verify: ok")


if __name__ == "__main__":
    main()
