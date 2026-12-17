#!/usr/bin/env python3
"""RE-011 #3922: emulate the node #115 per-block fee-history reward path offline.

The window 0x2a20d80..0x2a210d0 of the fee-history future 0x2a1fd20 builds the
reward rows (call 0x2a20e11 -> 0x2355610), converts the last receipt's
cumulative gas to binary64, orders the rows (0x26ce540 for 2..=20 rows, slot
0x64e7018 -> 0x57e6000 above) and selects one u128 reward per percentile.
This script reads the pinned ELF bytes and interprets that window with the
shared offline interpreter tools/x86_115.py. The node is never executed.

Allocator entry points and panic calls are the only stubs; every other direct
or indirect call in the window runs as target instructions. The result is
written as vectors.tsv; `--check` (default) requires the committed file to be
byte-identical and the negative controls to behave as recorded.

    python3 -B research/work-items/RE-011-node115-fee-history-reward-emulation/verify.py [--write]
"""
import argparse
import hashlib
import math
import random
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, STOP = 0x2A20D80, 0x2A210D0
FDES = {
    "fee-history future": (0x2A1FD20, 0x2A21C6D),
    "reward-row constructor": (0x2355610, 0x23558F1),
    "insertion sort": (0x26CE540, 0x26CE5EC),
    "large-slice sort entry": (0x57E6000, 0x57E619B),
    "reserve (rows)": (0x231E050, 0x231E0DE),
    "finish_grow (rows)": (0x231DC90, 0x231DD79),
}
SLOTS = {  # slot -> label; targets are read from R_X86_64_RELATIVE records
    0x64DF480: "alloc",
    0x64DF4A0: "dealloc",
    0x64DF498: "alloc-error",
    0x64DF580: "realloc-aligned",
    0x64DF588: "realloc",
    0x64DF590: "alloc-aligned",
    0x64DF848: "panic-sub-overflow",
    0x64DF520: "panic-add-overflow",
    0x64DF620: "panic-bounds",
    0x64E7018: "large-slice sort",
    0x64E7008: "grow-one (output)",
}
LOCATIONS = {
    0x642D118: ("z_forks/reth-rpc-eth-types/src/fee_history.rs", 34, 28),
    0x64438F8: ("z_forks/reth-rpc-eth-types/src/fee_history.rs", 68, 13),
    0x64438E0: ("z_forks/reth-rpc-eth-types/src/fee_history.rs", 70, 43),
}
CONSTANTS = {
    0x459498: 0x4059000000000000,  # 100.0 divisor
    0x459360: 0x43E0000000000000,  # 2^63 for the unsigned cast
    0x458D58: 0x43EFFFFFFFFFFFFF,  # largest binary64 below 2^64, saturation compare
}
DIRECT_CALLS = {0x2A20E11: 0x2355610, 0x2A2121D: 0x26CE540, 0x2355844: 0x231E050}
TX_STRIDE, RECEIPT_STRIDE, ROW_STRIDE = 0x150, 0x28, 0x20
U64, U128 = (1 << 64) - 1, (1 << 128) - 1
FRAME = x.STACK_TOP - 0x4000  # 16-byte aligned stack pointer at the window entry
MARK = 0x5A


def le(value, size):
    return (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little")


def f64_bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class Emulator:
    """One interpreter configuration: optional code patches and data overrides."""

    def __init__(self, image, patches=None, statics=None):
        self.image = image
        self.machine = x.Machine(image, patches or {})
        relative = image.relative()
        # .got holds zero in the file; serve each R_X86_64_RELATIVE slot its link-time value.
        got = image.named[".got"]
        self.machine.memory.statics.update({slot: value for slot, value in relative.items()
                                            if got["address"] <= slot < got["address"] + got["size"]})
        self.machine.memory.statics.update(statics or {})
        self.targets = {label: relative[slot] for slot, label in SLOTS.items()}
        hooked = {
            "alloc": self.alloc,
            "alloc-aligned": self.alloc_aligned,
            "realloc": self.realloc,
            "realloc-aligned": self.realloc_aligned,
            "dealloc": self.dealloc,
        }
        for label in ("alloc-error", "panic-sub-overflow", "panic-add-overflow", "panic-bounds"):
            hooked[label] = self.panic_hook(label)
        self.hooks = {self.targets[label]: hook for label, hook in hooked.items()}
        self.machine.slots = dict(self.hooks)
        self.machine.calls = {}
        hooked_targets = frozenset(self.hooks)

        class Native:
            """Every call target runs as target code unless it is a hooked allocator or panic entry."""

            def __contains__(self, va):
                return va not in hooked_targets

        self.machine.real = Native()

    # -- allocator stubs (bump allocation; contents are copied on reallocation)
    def bump(self, size, align=16):
        self.brk = (self.brk + align - 1) // align * align
        ptr = self.brk
        self.brk += max(size, 1)
        if self.brk > x.HEAP_BASE + x.HEAP_SIZE:
            raise x.Halt("heap exhausted")
        self.sizes[ptr] = size
        self.allocations.append(size)
        return ptr

    def alloc(self, m):
        m.regs[x.RAX] = self.bump(m.regs[x.RDI])

    def alloc_aligned(self, m):
        m.regs[x.RAX] = self.bump(m.regs[x.RDI], 1 << m.regs[x.RSI])

    def realloc(self, m, align=16):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        new = self.bump(size, align)
        m.memory.copy(new, old, min(self.sizes[old], size))
        m.regs[x.RAX] = new

    def realloc_aligned(self, m):
        self.realloc(m, 1 << m.regs[x.RDX])

    def dealloc(self, m):
        self.freed.append(m.regs[x.RDI])

    def panic_hook(self, label):
        def hook(m):
            location = m.regs[x.RDX] if label == "panic-bounds" else m.regs[x.RDI]
            raise x.Panicked((label, location, m.regs[x.R14]))
        return hook

    # -- one window execution
    def run(self, case):
        m = self.machine
        memory = m.memory
        memory.reset(x.HEAP_SIZE)
        self.brk, self.sizes, self.allocations, self.freed = x.HEAP_BASE, {}, [], []
        tx_ptr = self.bump(TX_STRIDE * len(case["tx"]))
        for index, (prefix, zero_cap, other_cap, priority_cap) in enumerate(case["tx"]):
            row = bytearray([MARK]) * TX_STRIDE
            row[0x00:0x10] = le(prefix, 16)
            row[0x40:0x50] = le(zero_cap, 16)
            row[0x50:0x60] = le(other_cap, 16)
            row[0x60:0x70] = le(priority_cap, 16)
            memory.put_bytes(tx_ptr + index * TX_STRIDE, bytes(row))
        receipt_ptr = self.bump(RECEIPT_STRIDE * len(case["cum"]))
        for index, cumulative in enumerate(case["cum"]):
            row = bytearray([MARK]) * RECEIPT_STRIDE
            row[0x18:0x20] = le(cumulative, 8)
            memory.put_bytes(receipt_ptr + index * RECEIPT_STRIDE, bytes(row))
        pct_ptr = self.bump(8 * len(case["pct"]))
        for index, bits in enumerate(case["pct"]):
            memory.write(pct_ptr + 8 * index, 8, bits)
        self.allocations = []
        m.regs = [x.POISON] * 16
        m.xmm = [x.POISON | x.POISON << 64] * 16
        m.unsupported_flags = {"cf", "of", "zf", "sf", "pf"}
        m.regs[x.RSP] = FRAME
        m.regs[x.RCX], m.regs[x.RDX] = tx_ptr, len(case["tx"])
        m.regs[x.RDI], m.regs[x.RAX] = receipt_ptr, case["base"]
        m.regs[x.RBP] = pct_ptr
        memory.write(FRAME + 0x1B8, 8, len(case["cum"]))
        memory.write(FRAME + 0x1B0, 8, receipt_ptr)
        memory.write(FRAME + 0x20, 8, len(case["pct"]))
        memory.write(FRAME + 0x00, 8, 0x0BB0000000000000)
        memory.write(FRAME + 0x08, 8, 0x0DD0000000000000)
        pc, steps = START, 0
        while pc != STOP:
            steps += 1
            if steps > 400000:
                raise x.Halt("step limit")
            row = m.cache.get(pc)
            if row is None:
                row = x.decode(m.read_code, pc)
                m.cache[pc] = row
            m.seen.add(pc)
            try:
                pc = m.step(row)
            except x.Panicked as stop:
                label, location, r14 = stop.args[0]
                return {"outcome": "panic", "label": label, "site": row.va, "location": location,
                        "r14": r14, "steps": steps}
        read = memory.read
        rows_ptr, rows_len = read(FRAME + 0x170, 8), read(FRAME + 0x178, 8)
        rows = [(read(rows_ptr + ROW_STRIDE * i, 16), read(rows_ptr + ROW_STRIDE * i + 0x10, 8))
                for i in range(rows_len)]
        out_cap, out_ptr, out_len = read(FRAME + 0x88, 8), read(FRAME + 0x90, 8), read(FRAME + 0x98, 8)
        rewards = [read(out_ptr + 16 * i, 16) for i in range(out_len)]
        return {"outcome": "ok", "rows": rows, "rows_cap": read(FRAME + 0x168, 8),
                "total": read(FRAME + 0x140, 8), "out_cap": out_cap, "rewards": rewards,
                "steps": steps}


def static_facts(image):
    facts = []
    for label, (start, end) in FDES.items():
        assert image.exact_fde(start) == (start, end), (label, hex(start))
        facts.append(f"fde {label} {start:#x}..{end:#x}")
    relative = image.relative()
    expected_targets = {0x64E7018: 0x57E6000}
    for slot, label in SLOTS.items():
        target = relative[slot]
        image.fde(target)
        if slot in expected_targets:
            assert target == expected_targets[slot], (label, hex(target))
        facts.append(f"slot {slot:#x} {label} -> {target:#x}")
    for slot, expected in LOCATIONS.items():
        assert image.location(slot, relative) == expected, hex(slot)
        facts.append(f"location {slot:#x} {expected[0]}:{expected[1]}:{expected[2]}")
    for va, bits in CONSTANTS.items():
        raw = int.from_bytes(image.blob[image.offset(va):image.offset(va) + 8], "little")
        assert raw == bits, hex(va)
        facts.append(f"constant {va:#x} {bits:#018x} {x.to_float(bits)!r}")
    for site, target in DIRECT_CALLS.items():
        row = x.decode(lambda va, n: image.blob[image.offset(va):image.offset(va) + n], site)
        assert row.op == "call" and row.target == target, hex(site)
        facts.append(f"call {site:#x} -> {target:#x}")
    return facts


# -- deterministic cases -----------------------------------------------------
PCT_GRID = [0.0, 0.1, 1.0, 5.0, 10.0, 25.0, 29.0, 33.3, 50.0, 66.6, 70.0, 75.0, 90.0, 95.0, 99.0, 99.9, 100.0]
PCT_ODD = [-1.0, -0.0, 100.5, 150.0, 1e308, math.inf, -math.inf, math.nan, 5e-324, 1e-300]


def tx(prefix, zero_cap, other_cap, priority_cap):
    return (prefix, zero_cap, other_cap, priority_cap)


def explicit_cases():
    """Hand-chosen boundaries: empty inputs, unpaired tails, 128-bit prefixes/caps, cast and rounding edges."""
    p = lambda *values: [f64_bits(v) for v in values]  # noqa: E731
    small = [tx(0, 4, 900, 0), tx(1, 0, (1 << 64) + 4, 0), tx(2, 0, 200, 7)]
    cases = [
        ("empty", 5, [], [], p(50.0)),
        ("no-tx", 5, [], [21000], p(0.0, 50.0, 100.0)),
        ("no-receipt", 5, small, [], p(50.0)),
        ("no-percentile", 5, small, [2, 5, 8], []),
        ("paired", 5, small, [2, 5, 8], p(0.0, 25.0, 50.0, 75.0, 100.0)),
        ("unpaired-receipt-tail", 5, small, [2, 5, 8, 7, 1], p(0.0, 50.0, 100.0)),
        ("unpaired-tx-tail", 5, small + small, [2, 5, 8], p(10.0, 90.0)),
        ("underflow-1", 5, small, [4, 3, 9], p(50.0)),
        ("underflow-last", 5, small, [4, 9, 8], p(50.0)),
        ("zero-gas", 5, small, [0, 0, 0], p(0.0, 50.0, 100.0)),
        ("prefix-128", 0, [tx(1 << 64, 9, 11, 1), tx(1 << 127, 9, 11, 2), tx(U128, 9, 11, 3), tx(2, 9, 11, 4),
                          tx(3, 9, 11, 0), tx(1, 9, 11, 0), tx(0, 9, 11, 0)], [1, 2, 3, 4, 5, 6, 7],
         p(0.0, 15.0, 30.0, 45.0, 60.0, 75.0, 90.0, 100.0)),
        ("cap-below-base", 1 << 63, [tx(0, (1 << 63) - 1, 0, 0), tx(1, 0, 1 << 63, 0), tx(2, 0, (1 << 64) + 4, U128)],
         [10, 20, 30], p(0.0, 50.0, 100.0)),
        ("borrow-limb", 5, [tx(1, 0, (1 << 64) + 4, 0)], [1], p(100.0)),
        ("max-base", U64, [tx(0, U128, 0, 0), tx(2, 0, U128, 1 << 100)], [U64 - 1, U64], p(0.0, 100.0)),
        ("cast-nan-inf", 0, small, [3, 6, 9], p(math.nan, math.inf, -math.inf, -0.0, -5.0)),
        ("cast-huge", 0, small, [3, 6, U64], p(1e308, 100.0, 1e20)),
        ("total-2^53+1", 0, [tx(0, 1, 0, 0), tx(0, 2, 0, 0)], [(1 << 52), (1 << 53) + 1], p(50.0, 100.0)),
        ("total-u64-max", 0, [tx(0, 1, 0, 0), tx(0, 2, 0, 0)], [1 << 63, U64], p(50.0, 99.9, 100.0)),
        ("saturation-2^63", 0, [tx(0, 1, 0, 0), tx(0, 2, 0, 0), tx(0, 3, 0, 0)], [1 << 63, (1 << 63) + 1, (1 << 63) + 2],
         p(1e308, 200.0, 100.0)),
        ("rounding-29", 0, [tx(0, 1, 0, 0), tx(0, 2, 0, 0), tx(0, 3, 0, 0)], [28, 29, 100], p(29.0, 58.0, 87.0)),
        ("rounding-57", 0, [tx(0, 1, 0, 0), tx(0, 2, 0, 0), tx(0, 3, 0, 0)], [56, 57, 100], p(57.0)),
        ("unsorted-percentiles", 0, [tx(0, r, 0, 0) for r in range(1, 9)], list(range(10, 90, 10)),
         p(90.0, 10.0, 50.0, 0.0, 100.0)),
        ("percentile-over-100", 0, [tx(0, r, 0, 0) for r in range(1, 6)], [1, 2, 3, 4, 5], p(100.5, 150.0)),
        ("ties-21", 7, [tx(0, 20, 0, 0)] * 21, list(range(1, 22)), p(0.0, 33.0, 66.0, 100.0)),
        ("sorted-24", 0, [tx(0, r, 0, 0) for r in range(24)], list(range(5, 125, 5)), p(10.0, 50.0, 90.0)),
        ("descending-24", 0, [tx(0, 100 - r, 0, 0) for r in range(24)], list(range(5, 125, 5)), p(10.0, 50.0, 90.0)),
        ("descending-ties-24", 0, [tx(0, 50 - r // 2, 0, 0) for r in range(24)], list(range(5, 125, 5)),
         p(10.0, 50.0, 90.0)),
        ("sorted-then-drop-22", 0, [tx(0, r, 0, 0) for r in range(21)] + [tx(0, 0, 0, 0)], list(range(3, 69, 3)),
         p(1.0, 50.0, 99.0)),
    ]
    return cases


def random_value(rng, base):
    choice = rng.randrange(10)
    if choice < 3:
        return base + rng.randrange(-3, 4) if base > 3 else rng.randrange(8)
    if choice < 5:
        return rng.getrandbits(rng.choice((8, 16, 32, 40)))
    if choice < 7:
        return base + rng.getrandbits(rng.choice((10, 30, 50)))
    if choice < 8:
        return rng.choice((0, 1, 1 << 63, U64, 1 << 64, (1 << 64) + 4, 1 << 127, U128))
    return rng.getrandbits(rng.choice((64, 72, 100, 128)))


def random_case(rng, index):
    base = rng.choice((0, 0, 1, 7, 10**9, 25 * 10**9, 1 << 32, 1 << 63, U64))
    n_tx = rng.choice((0, 1, 2, 3, 4, 5, 6, 8, 12, 16, 19, 20, 21, 22, 25, 31, 40, 48))
    n_receipt = max(0, n_tx + rng.choice((0, 0, 0, 0, -1, 1, -3, 3)))
    tie_pool = [random_value(rng, base) for _ in range(rng.choice((1, 2, 3, 50)))]
    rows = []
    for _ in range(n_tx):
        prefix = rng.choice((0, 0, 1, 2, 2, 2, 3, 1 << 64, 1 << 127, U128))
        zero_cap = rng.choice(tie_pool) if rng.random() < 0.5 else random_value(rng, base)
        other_cap = rng.choice(tie_pool) if rng.random() < 0.5 else random_value(rng, base)
        priority_cap = rng.choice((0, 1, 2, 10**9, rng.getrandbits(40), rng.getrandbits(128)))
        rows.append(tx(prefix, zero_cap & U128, other_cap & U128, priority_cap))
    cumulative, value = [], 0
    for _ in range(n_receipt):
        step = rng.choice((0, 1, 21000, rng.getrandbits(16), rng.getrandbits(32), rng.getrandbits(44)))
        value = min(value + step, U64)
        cumulative.append(value)
    if cumulative and rng.random() < 0.08:
        cumulative[-1] = rng.choice((U64, (1 << 53) + 1, (1 << 63) + 1024, 1 << 63))
    if len(cumulative) > 1 and rng.random() < 0.08:
        at = rng.randrange(1, len(cumulative))  # a decrease; it panics only inside the zipped prefix
        cumulative[at] = max(cumulative[at - 1] - rng.randrange(1, 1000), 0)
    mode = rng.randrange(10)
    if mode < 6:
        pct = sorted(rng.sample(PCT_GRID, rng.randrange(0, 7)) + [rng.uniform(0, 100) for _ in range(rng.randrange(3))])
    elif mode < 8:
        pct = [rng.uniform(0, 100) for _ in range(rng.randrange(1, 6))]
    else:
        pct = sorted(rng.sample(PCT_GRID, 3)) + rng.sample(PCT_ODD, rng.randrange(1, 4))
    return (f"random-{index}", base, rows, cumulative, [f64_bits(v) for v in pct])


def all_cases(count):
    rng = random.Random(0x115F)
    cases = explicit_cases()
    cases += [random_case(rng, index) for index in range(count)]
    return [dict(name=name, base=base, tx=rows, cum=cum, pct=pct) for name, base, rows, cum, pct in cases]


# -- serialisation -------------------------------------------------------------
HEADER = ("# RE-011 node #115 fee-history reward window 0x2a20d80..0x2a210d0, tools/x86_115.py emulation\n"
          "# name\tbase_fee\ttx prefix:zero_cap:other_cap:priority_cap (hex u128, ';')\treceipt cumulative (hex u64)"
          "\tpercentile binary64 bits (hex)\toutcome\ttotal binary64 bits\tnative ordered rows reward:gas\trewards\n")


def hexes(values):
    return ",".join(f"{v:x}" for v in values)


def line(case, result):
    tx_field = ";".join(":".join(f"{v:x}" for v in row) for row in case["tx"])
    head = [case["name"], f"{case['base']:x}", tx_field, hexes(case["cum"]), hexes(case["pct"])]
    if result["outcome"] == "panic":
        file, line_no, column = LOCATIONS.get(result["location"], ("?", 0, 0))
        index = result["r14"] if result["site"] == 0x23558A4 else 0 if result["site"] == 0x23558B3 else -1
        outcome = f"panic:{result['label']}:{result['site']:x}:{line_no}:{column}:{index}"
        return "\t".join(head + [outcome, "-", "-", "-"])
    rows = ",".join(f"{reward:x}:{gas:x}" for reward, gas in result["rows"])
    return "\t".join(head + ["ok", f"{result['total']:x}", rows, hexes(result["rewards"])])


# -- negative controls (code/data changes that a wrong model would correspond to)
CONTROLS = [
    ("threshold-ge->gt", "selection advances while acc <= threshold", {0x2A21073: 0x77}, {}),
    ("last-row-bound", "cursor may advance past len-1", {0x2A21078: 0x77}, {}),
    ("prefix-lt-3", "second cap applies from prefix 3", {0x23556BF: 0x03, 0x23557F9: 0x03}, {}),
    ("cap-select-swapped", "zero prefix selects the +0x50 cap", {0x2355691: 0x94, 0x23557C3: 0x94}, {}),
    ("total-second-last", "total reads the preceding receipt", {0x2A20E1F: 0xC8}, {}),
    ("divisor-99", "threshold divides by 99.0", {}, {0x459498: f64_bits(99.0)}),
    ("no-saturation", "thresholds above u64 keep the 2^63 conversion", {0x2A21057: 0x40}, {}),
]


def run_cases(emulator, cases):
    results = []
    for case in cases:
        try:
            results.append(emulator.run(case))
        except x.Halt as halt:
            results.append({"outcome": "halt", "reason": str(halt)})
    return results


def outputs(result):
    if result["outcome"] == "ok":
        return ("ok", tuple(result["rewards"]))
    if result["outcome"] == "panic":
        return ("panic", result["label"], result["site"])
    return ("halt", result["reason"])


def format_outcome(outcome):
    kind, detail = outcome
    if kind == "ok":
        return "rewards [" + ",".join(f"{v:#x}" for v in detail) + "]"
    return f"{kind} {detail}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="rewrite vectors.tsv instead of checking it")
    parser.add_argument("--random", type=int, default=480)
    args = parser.parse_args()
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    assert digest == SHA256, digest
    print("target", SHA256, len(blob), "bytes; python", sys.version.split()[0])
    for tool in ("x86_115.py", "elf_index.py", "fde_extents.py"):
        print("tool", tool, hashlib.sha256((ROOT / "tools" / tool).read_bytes()).hexdigest())
    image = x.Image(blob)
    for fact in static_facts(image):
        print(fact)
    cases = all_cases(args.random)
    base = Emulator(image)
    results = run_cases(base, cases)
    halts = [(c["name"], r["reason"]) for c, r in zip(cases, results) if r["outcome"] == "halt"]
    assert not halts, halts[:5]
    text = HEADER + "".join(line(c, r) + "\n" for c, r in zip(cases, results))
    path = PACKET / "vectors.tsv"
    if args.write:
        path.write_text(text)
    elif path.read_text() != text:
        raise SystemExit("vectors.tsv differs from the emulation")
    ok = [r for r in results if r["outcome"] == "ok"]
    panics = {}
    for r in results:
        if r["outcome"] == "panic":
            panics[(r["label"], r["site"])] = panics.get((r["label"], r["site"]), 0) + 1
    steps = sum(r["steps"] for r in results)
    print(f"cases {len(cases)} ok {len(ok)} panics {sorted((k[0], hex(k[1]), v) for k, v in panics.items())}")
    print(f"emulated instructions {steps}; distinct addresses {len(base.machine.seen)}")
    reached = {va: va in base.machine.seen for va in (0x2A20E46, 0x2A20F50, 0x2A2121D, 0x2A21242, 0x57E6087,
                                                       0x57E6100, 0x57E6199, 0x2A21087, 0x2355844, 0x231DD05)}
    print("reached", " ".join(f"{va:#x}={int(hit)}" for va, hit in reached.items()))
    for va in (0x2A20E46, 0x2A20F50, 0x2A2121D, 0x2A21242, 0x57E6087, 0x57E6100, 0x2355844):
        assert reached[va], hex(va)
    for r in ok:
        assert r["out_cap"] == len(r["rewards"])
    print("vectors.tsv", hashlib.sha256(text.encode()).hexdigest(), "(written)" if args.write else "(matches)")
    reference = [outputs(r) for r in results]
    for name, meaning, patches, statics in CONTROLS:
        emulator = Emulator(image, patches, statics)
        changed = None
        for index, case in enumerate(cases):
            try:
                result = emulator.run(case)
            except x.Halt as halt:
                result = {"outcome": "halt", "reason": str(halt)}
            if outputs(result) != reference[index]:
                changed = (case["name"], outputs(result)[:2], reference[index][:2])
                break
        assert changed, name
        print(f"control {name} ({meaning}): first differing case {changed[0]}: "
              f"{format_outcome(changed[1])} instead of {format_outcome(changed[2])}")


if __name__ == "__main__":
    main()
