#!/usr/bin/env python3
"""Interpret the paths of #115 fee quote 0x3c15ba0 that the earlier quote corpora do not reach.

The machine is the instruction interpreter of tools/risk_position_update115.py over the
authenticated bytes of the pinned image. The fixture layout is that of
../RE-010-node115-netting-fees/builder_quotes.py, extended with the option tag of the
scale, nonempty builder share lists, the allocation and panic slots, and signed notionals.
The binary is never executed.
"""
import argparse
from dataclasses import astuple, dataclass
import hashlib
import importlib.util
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import risk_position_update115 as cpu  # noqa: E402
import foundation_lsda_call_site as lsda  # noqa: E402

PRIOR = ROOT / "research/work-items/RE-010-node115-netting-fees"


def _load(name):
    spec = importlib.util.spec_from_file_location(f"prior_{name}", PRIOR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


prior_q, prior_b = _load("quotes"), _load("builder_quotes")

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODY, END = 0x3c15ba0, 0x3c16675
BUILDER_REWARD, DISCOUNT, REFERRAL_REWARD, VOLUME_ITER = 0x3c154d0, 0x3c17390, 0x3c15810, 0x4561f70
REAL = {BUILDER_REWARD, DISCOUNT, REFERRAL_REWARD, VOLUME_ITER}
REPORTER = 0x4524e40
# Slot -> RELATIVE target (None: GLOB_DAT with no file value).
ALLOC, HANDLE_ERROR, RELEASE, MEMCPY, UNWRAP = 0x64df480, 0x64df498, 0x64df4a0, 0x64df508, 0x64df6a0
SLOT_TARGETS = {ALLOC: 0x6355830, HANDLE_ERROR: 0x141e264, RELEASE: 0x635de30, MEMCPY: None,
                UNWRAP: 0x1680c30, 0x64e4ea8: REPORTER, 0x64e6da8: DISCOUNT,
                0x64e9638: BUILDER_REWARD, 0x64e9640: REFERRAL_REWARD}
FAKE = {ALLOC: 0xFA000000, HANDLE_ERROR: 0xFA000010, RELEASE: 0xFA000020, MEMCPY: 0xFA000030,
        UNWRAP: 0xFA000040}
TRACKER, INPUT, OUTPUT, USER, REF, TIERS, VOLUME, BUILDER_USER, BUILDER = (
    cpu.HEAP_BASE + i * 0x200 for i in range(9))
SHARES = cpu.HEAP_BASE + 0x1200
ARENA, ARENA_END = cpu.HEAP_BASE + 0x1400, cpu.HEAP_BASE + 0x2000
TIERS_DATA = prior_b.TIERS_DATA
LIMIT, MAX, I64 = 1 << 63, (1 << 64) - 1, (1 << 63) - 1
PANIC_LOCATION = 0x6476588


def check(ok, message):
    if not ok:
        raise ValueError(message)


class Diverged(Exception):
    pass


@dataclass(frozen=True)
class Fixture:
    # The first 21 fields are those of builder_quotes.Fixture, in the same order.
    user: int = 6
    ref: int = 7
    notional: int = 10_000_000
    volume: int = 40_000
    cross: int = 1
    mode: int = 0
    custom: int = 2
    x: float = 0.00025
    y: float = 0.0001
    tx: float = 0.00025
    ty: float = 0.0001
    level: float = 0.
    other: float = 1.
    factor: float = 1.
    discount: float = 0.05
    keep: float = 0.2
    scale: float = 0.
    reduced: int = 0
    present: int = 0
    fee: int = 0
    builder_level: float = 1.
    # New inputs: option tag of the scale at input +0, number of builder shares,
    # a forged share length (-1: the real count), and a null allocation.
    tag: int = 1
    shares: int = 0
    forged_len: int = -1
    alloc_fail: int = 0


def cases():
    F = Fixture
    big = 9_000_000_000_000_000_000
    return [
        # A: scale option absent (input +0 = 0) outside a trial; the scale word is
        # garbage and must not be read. Positive and rebate rates, both lanes.
        F(tag=0, scale=5., custom=1), F(tag=0, scale=5., custom=1, cross=0),
        F(tag=0, scale=5., custom=1, x=-0.0002), F(tag=0, scale=5., custom=0, x=-0.0002, y=-0.0001),
        F(tag=0, scale=5., custom=1, reduced=1), F(tag=0, scale=5., custom=1, x=-0.0002, reduced=1),
        F(tag=0, scale=0.5, custom=1, present=1, fee=10),
        # B: the same inside an active trial (user +0x70 set).
        F(tag=0, scale=5.), F(tag=0, scale=5., tx=-0.0002), F(tag=0, scale=5., tx=-0.0002, cross=0),
        F(tag=0, scale=5., ty=-0.0003, reduced=1, cross=0), F(tag=0, scale=5., tx=0.0003, x=-0.0001),
        # E: nonempty builder share lists are cloned into the result.
        F(present=1, fee=10, shares=1), F(present=1, fee=10, shares=2), F(present=1, fee=10, shares=3),
        F(present=1, fee=10, shares=3, mode=1), F(present=1, fee=0, shares=2, x=-0.0002, y=0.),
        F(present=1, fee=10, shares=2, builder_level=0.),
        # Allocation failure while cloning, and a forged length the clone rejects.
        F(present=1, fee=10, shares=2, alloc_fail=1),
        F(present=1, fee=10, shares=1, forged_len=1 << 58),
        F(present=1, fee=10, shares=1, forged_len=1 << 59),
        F(present=1, fee=10, shares=1, forged_len=(LIMIT - 8) // 32, alloc_fail=1),
        # F: the builder stake reward product is clamped (+ and -).
        F(present=1, fee=10, builder_level=2., factor=1e300, notional=10_000_000),
        F(present=1, fee=10, builder_level=2., factor=-1e300, notional=10_000_000),
        F(present=1, fee=10, builder_level=2., factor=1e300, shares=2),
        # H: the referrer reward product is clamped (mode 1 uses tracker +0x90).
        F(mode=1, keep=1e300), F(mode=1, keep=-1e300), F(mode=1, keep=1e300, custom=1),
        # G and I: a negative multiplier gives a share fraction outside [0, 1]. The
        # apportioned share is clamped, and the residual subtraction overflows.
        F(custom=1, ref=0, scale=-0.5, x=10., notional=big),
        F(custom=1, ref=0, scale=-0.5, x=10., notional=1 << 62),
        F(custom=1, ref=0, scale=-0.9, x=-10., y=0., notional=big),
        F(custom=1, ref=0, scale=-2., x=10., notional=big),
        F(custom=1, ref=0, scale=-0.5, x=1e-3, notional=big),
        F(custom=1, ref=7, scale=-0.5, x=10., notional=big, mode=1, keep=0.5),
        # J: base fee, trial surcharge and explicit builder charge carry out of u64.
        F(present=1, fee=MAX, x=10., tx=100., notional=big),
        F(present=1, fee=MAX, x=10., tx=100., notional=big, shares=1),
        F(present=1, fee=MAX, x=10., tx=10., notional=big),
        F(present=1, fee=1, x=10., tx=100., notional=big),
        # K: a negative notional fails the unsigned conversion before any rate is read.
        F(notional=-1), F(notional=-(1 << 63), present=1, fee=10, shares=2),
        F(notional=-5, user=0xff),
    ]


def reference(machine, case, events):
    user_key, ref_key, builder_key = (bytes([v]) * 20 for v in (case.user, case.ref, 8))
    memory = machine.memory
    memory.reset(ARENA_END - cpu.HEAP_BASE)
    for address, size in [(TRACKER, 0x200), (USER, 0x100), (REF, 0x100), (BUILDER_USER, 0x100),
                          (INPUT, 0x40), (BUILDER, 0x40)]:
        memory.put_bytes(address, bytes(size))
    allocations = {}
    cursor = [ARENA]
    events.clear()

    def pack(address, fmt, *values):
        memory.put_bytes(address, struct.pack("<" + fmt, *values))

    def lookup(current):
        check(current.regs[cpu.RDI] == TRACKER + 0xb0, "wrong table")
        key = memory.bytes_at(current.regs[cpu.RSI], 20)
        rows = {user_key: USER, builder_key: BUILDER_USER}
        if case.ref:
            rows[ref_key] = REF
        check(key in rows, "wrong key")
        current.regs[cpu.RAX] = rows[key]

    def alloc(current):
        size = current.regs[cpu.RDI]
        events.append(("alloc", size))
        if case.alloc_fail:
            current.regs[cpu.RAX] = 0
            return
        at = (cursor[0] + 15) & -16
        check(0 < size and at + size <= ARENA_END, "arena")
        cursor[0] = at + size
        memory.put_bytes(at, bytes([0xA5]) * size)
        allocations[at] = size
        current.regs[cpu.RAX] = at

    def copy(current):
        dst, src, count = current.regs[cpu.RDI], current.regs[cpu.RSI], current.regs[cpu.RDX]
        check(dst in allocations and count <= allocations[dst], "copy target")
        events.append(("copy", count))
        memory.put_bytes(dst, memory.bytes_at(src, count))
        current.regs[cpu.RAX] = dst

    def diverge(name):
        def hook(current):
            raise Diverged((name, current.regs[cpu.RDI], current.regs[cpu.RSI]))
        return hook

    def release(current):
        raise Diverged(("release", current.regs[cpu.RDI], current.regs[cpu.RSI]))

    def report(current):
        events.append(("report", current.regs[cpu.RDI], current.regs[cpu.RSI]))

    machine.calls[0x4716f00] = lookup
    machine.slots[FAKE[ALLOC]] = alloc
    machine.slots[FAKE[MEMCPY]] = copy
    machine.slots[FAKE[HANDLE_ERROR]] = diverge("handle_error")
    machine.slots[FAKE[UNWRAP]] = diverge("unwrap_failed")
    machine.slots[FAKE[RELEASE]] = release
    machine.slots[REPORTER] = report
    pack(TRACKER + 0x38, "QQ", TIERS, len(TIERS_DATA))
    for index, pair in enumerate(TIERS_DATA):
        pack(TIERS + 16 * index, "dd", *pair)
    pack(TRACKER + 0x68, "dd", case.x, case.y)
    pack(TRACKER + 0x88, "dd", case.discount, case.keep)
    pack(USER, "Qdd", int(case.custom != 0), case.x, case.y)
    pack(USER + 0x28, "d", case.level)
    pack(USER + 0x50, "dd", case.tx, case.ty)
    pack(USER + 0x70, "Qd", int(case.custom == 2), case.factor)
    pack(USER + 0xa0, "QQQQ", 2, VOLUME, 0, 1 + int(case.volume == MAX))
    pack(VOLUME + 8, "Q", case.volume)
    pack(VOLUME + 0x40, "Q", 1)
    pack(USER + 0xc4, "B20s", int(bool(case.ref)), ref_key)
    pack(REF, "I", 1)
    pack(REF + 0x28, "d", case.other)
    pack(BUILDER_USER, "I", 1)
    pack(BUILDER_USER + 0x28, "d", case.builder_level)
    pack(INPUT, "QdQqQ20sBB", case.tag, case.scale, case.reduced, case.notional,
         BUILDER if case.present else 0, user_key, case.cross, case.mode)
    shares = b""
    for index in range(case.shares):
        # u64 share at +0, address at +8, four padding bytes that a byte copy keeps.
        shares += struct.pack("<Q20s4s", 1000 + index, bytes([0x20 + index]) * 20, b"\x5c" * 4)
    memory.put_bytes(SHARES, shares + b"\xee" * (0x200 - len(shares)))
    if case.present:
        length = case.shares if case.forged_len < 0 else case.forged_len
        pack(BUILDER, "QQQQ20s", case.shares, SHARES if case.shares else 8, length, case.fee, builder_key)
    try:
        machine.run(BODY, {cpu.RDI: OUTPUT, cpu.RSI: TRACKER, cpu.RDX: INPUT})
    except Diverged as stop:
        name, rdi, rsi = stop.args[0]
        return ("stop", name, rdi, rsi, len([e for e in events if e[0] == "alloc"]))
    check(machine.regs[cpu.RAX] == OUTPUT, "wrong return")
    cap = memory.read(OUTPUT + 0x28, 8)
    present = cap != LIMIT
    check(present == bool(case.present), "builder presence")
    copied = "-"
    if present:
        pointer, length = memory.read(OUTPUT + 0x30, 8), memory.read(OUTPUT + 0x38, 8)
        check(cap == length == case.shares, "share capacity and length")
        if case.shares:
            check(pointer in allocations and allocations[pointer] == 32 * case.shares, "share buffer")
            check(pointer != SHARES, "shares are cloned, not borrowed")
            copied = int(memory.bytes_at(pointer, 32 * case.shares) == shares)
        else:
            check(pointer == 8, "dangling empty pointer")
            copied = 1
        check(memory.bytes_at(OUTPUT + 0x48, 20) == builder_key, "builder address")
        check(memory.bytes_at(SHARES, len(shares)) == shares, "input shares unchanged")
    has = memory.read(OUTPUT, 8)
    check(has in (0, 1), "referral tag")
    if has:
        check(case.ref and memory.bytes_at(OUTPUT + 16, 20) == ref_key, "referral address")
    referral = memory.read(OUTPUT + 8, 8) if has else 0
    fields = struct.unpack("<QQQqq", memory.bytes_at(OUTPUT + 0x60, 40))
    amount = memory.read(OUTPUT + 0x40, 8) if present else "-"
    reports = [f"{rdi:x}:{rsi:x}" for kind, *rest in events if kind == "report" for rdi, rsi in [rest]]
    return (*fields, has, referral, int(present), amount, copied, ",".join(reports) or "-")


def new_machine(image, patches=None):
    machine = cpu.Machine(image, patches)
    machine.real = REAL
    for slot, target in SLOT_TARGETS.items():
        machine.memory.statics[slot] = FAKE.get(slot, target)
    return machine


def authenticate(image):
    prior_b.authenticate(image)
    relative = image.relative()
    for slot, target in SLOT_TARGETS.items():
        check(relative.get(slot) == target, f"slot {slot:#x}")
    # Call edges of the new paths: (call site, slot).
    edges = [(0x3c15fef, HANDLE_ERROR), (0x3c16013, ALLOC), (0x3c16045, MEMCPY),
             (0x3c165a3, 0x64e4ea8), (0x3c165df, 0x64e4ea8), (0x3c1662c, UNWRAP),
             (0x3c1663a, HANDLE_ERROR), (0x3c16667, RELEASE)]
    for pc, slot in edges:
        raw = image.blob[image.offset(pc):image.offset(pc) + 6]
        check(raw[:2] == b"\xff\x15" and pc + 6 + struct.unpack("<i", raw[2:])[0] == slot, f"edge {pc:#x}")
    resume = image.blob[image.offset(0x3c16670):image.offset(0x3c16670) + 5]
    check(resume[0] == 0xe8 and 0x3c16675 + struct.unpack("<i", resume[1:])[0] == 0x63f0a50, "resume call")
    # Locations: the unwrap panic, and the two overflow reports (rsi at 0x3c165d0, 0x3c1659a).
    for location, expected in [(PANIC_LOCATION, (b"l1/src/qtys/mod.rs", 847, 1)),
                               (0x64765d0, (b"l1/src/qtys/mod.rs", 833, 1)),
                               (0x64935f8, (b"l1/src/qtys/impl_ntl.rs", 70, 1))]:
        at = image.offset(location)
        length, line, column = struct.unpack("<QII", image.blob[at + 8:at + 24])
        name = image.blob[image.offset(relative[location]):][:length]
        check((name, line, column) == expected, f"location {location:#x}")
        print(f"location {location:#x}", name.decode(), line, column)
    message = image.blob[image.offset(0x7bc44d):][:0x2b]
    check(message == b"called `Result::unwrap()` on an `Err` value", "panic message")
    for pc, location in [(0x3c1659a, 0x64935f8), (0x3c165d0, 0x64765d0), (0x3c1661b, PANIC_LOCATION)]:
        raw = image.blob[image.offset(pc):image.offset(pc) + 7]
        check(raw[1:3] in (b"\x8d\x35", b"\x8d\x05") and pc + 7 + struct.unpack("<i", raw[3:])[0] == location,
              f"location load {pc:#x}")


def landing_pads(image):
    """Decode the LSDA call-site table of the FDE at 0x3c15ba0."""
    data = image.blob
    named = {s["name"]: s for s in lsda.parse_sections(data)}
    frame, table = named[".eh_frame"], named[".gcc_except_table"]
    _, fdes = lsda.walk_eh_frame(data[frame["offset"]:frame["offset"] + frame["size"]], frame["va"])
    fde = [row for row in fdes if row["entry"] == BODY]
    check(len(fde) == 1 and fde[0]["end"] == END and fde[0]["lsda"], "FDE and LSDA")
    decoded = lsda.decode_lsda(data[table["offset"]:table["offset"] + table["size"]],
                               fde[0]["lsda"]["value"], table["va"])
    sites = [(BODY + s["start_offset"], BODY + s["start_offset"] + s["byte_length"],
              BODY + int(s["landing_pad"], 16) if int(s["landing_pad"], 16) else 0, s["action"])
             for s in decoded["call_sites"]]
    expected = [(0x3c15ba0, 0x3c160ae, 0, 0), (0x3c160ae, 0x3c160cb, 0x3c16642, 0),
                (0x3c160cb, 0x3c162d7, 0, 0), (0x3c162d7, 0x3c16368, 0x3c16642, 0),
                (0x3c1659a, 0x3c165a9, 0x3c16640, 0), (0x3c165a9, 0x3c16675, 0, 0)]
    check(sites == expected, f"call sites {sites}")
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    raw = data[image.offset(BODY):image.offset(BODY) + END - BODY]
    calls = [i.address for i in cs.disasm(raw, BODY) if i.mnemonic == "call"]
    covered = {pc: pad for pc in calls for start, end, pad, _ in sites if start <= pc < end and pad}
    check(covered == {0x3c160c5: 0x3c16642, 0x3c162df: 0x3c16642, 0x3c16362: 0x3c16642,
                      0x3c165a3: 0x3c16640}, f"calls with a pad {covered}")
    for start, end, pad, _ in sites:
        print(f"call site {start:#x}..{end:#x} pad {pad:#x}")
    return covered


def finite_builder_product(image):
    """0x3c15f86 needs the explicit-charge product to be +inf or NaN.

    xmm0 is cvtsi2sd(r12) at 0x3c15df8, after the js at 0x3c15de5 rejected a negative r12,
    and no instruction on either path to 0x3c15f56 writes xmm0. xmm1 is a u64 converted
    exactly by unpcklps/subpd and divided by 100000. Both are finite and bounded, so the
    product is at most (2^64 / 1e5) * 2^63, far below DBL_MAX, and never NaN.
    """
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    raw = image.blob[image.offset(0x3c15dfd):image.offset(0x3c15f56)]
    writers = []
    for insn in cs.disasm(raw, 0x3c15dfd):
        _, written = insn.regs_access()
        if any(insn.reg_name(r) in ("xmm0", "ymm0", "zmm0") for r in written):
            writers.append(insn.address)
    check(writers == [], f"xmm0 writers {writers}")
    check(image.blob[image.offset(0x3c15de5):][:2] == b"\x0f\x88", "sign guard")
    check(image.blob[image.offset(0x3c15df8):][:5] == bytes.fromhex("f2490f2ac4"), "cvtsi2sd xmm0, r12")
    bound = float(MAX) / 100000. * float(LIMIT)
    check(bound < 1.8e308 and bound == bound, "bound")
    print(f"0x3c15f86 unreachable: product <= {bound:.6e}, no xmm0 writer in 0x3c15dfd..0x3c15f56")


CONTROLS = [
    (0x3c15cfc, 0x75, 0x74),   # A: scale option test inverted (tag 0 reads the scale word)
    (0x3c16190, 0x85, 0x84),   # B: the same test on the trial path
    (0x3c15d0a, 0x10, 0x08),   # A: reduced byte read from +0x08 (the scale word)
    (0x3c15fc7, 0x05, 0x04),   # E: element size 32 -> 16
    (0x3c15fe4, 0x97, 0x92),   # D: capacity overflow seta -> setb
    (0x3c165c3, 0x40, 0x41),   # I: residual saturation cmovo -> cmovno
    (0x3c16606, 0x43, 0x42),   # J: debit saturation cmovae -> cmovb
    (0x3c15de6, 0x88, 0x89),   # K: sign guard js -> jns
    (0x3c1626d, 0x5d, 0x5f),   # F: builder reward clamp minsd -> maxsd
    (0x3c1653a, 0x5d, 0x5f),   # H: referral clamp minsd -> maxsd
    (0x3c16462, 0x5d, 0x5f),   # G: apportion clamp minsd -> maxsd
]


def controls(image, tasks, outputs):
    detected = 0
    for address, original, replacement in CONTROLS:
        check(image.blob[image.offset(address)] == original, f"source {address:#x}")
        machine = new_machine(image, {address: replacement})
        events = []
        for index, case in enumerate(tasks):
            try:
                observed = reference(machine, case, events)
            except (cpu.Halt, ValueError) as error:
                observed = ("error", str(error))
            if observed != outputs[index]:
                print("detected", hex(address), "on case", index)
                detected += 1
                break
        else:
            raise ValueError(f"undetected mutation {address:#x}")
    return detected


def prior_coverage(image):
    seen = set()
    machine = cpu.Machine(image)
    machine.real = {prior_q.DISCOUNT, prior_q.REWARD}
    machine.memory.statics.update(prior_q.SLOTS)
    machine.slots[REPORTER] = lambda current: None
    for case in prior_q.cases():
        prior_q.reference(machine, case)
    seen |= machine.seen
    machine = cpu.Machine(image)
    machine.real = REAL
    machine.memory.statics.update(prior_b.SLOTS)
    machine.slots[REPORTER] = lambda current: None
    for case in prior_b.cases():
        prior_b.reference(machine, case)
    return seen | machine.seen


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = cpu.load_image(expected=SHA)
    authenticate(image)
    pads = landing_pads(image)
    finite_builder_product(image)
    machine = new_machine(image)
    events = []
    tasks = cases()
    outputs = [reference(machine, case, events) for case in tasks]
    rows = ["\t".join(map(str, (*astuple(case), *observed))) + "\n"
            for case, observed in zip(tasks, outputs, strict=True)]
    # The quote reads no share: each returning case with shares equals the same
    # case with an empty list, apart from the copy flag.
    from dataclasses import replace
    paired = 0
    for case, observed in zip(tasks, outputs):
        if case.shares and observed[0] != "stop":
            empty = reference(new_machine(image), replace(case, shares=0), [])
            check(empty[:-2] == observed[:-2] and empty[-1] == observed[-1], f"shares changed {case}")
            paired += 1
    print(paired, "share cases equal their empty-list twins")
    decoded = cpu.decode_range(image, BODY, END)
    body = [row.va for row in decoded]
    prior = prior_coverage(image)
    own = set(machine.seen)
    before = [va for va in body if va not in prior]
    after = [va for va in body if va not in prior | own]
    print(f"0x3c15ba0: {len(body) - len(before)}/{len(body)} by the prior corpora, "
          f"{len(body) - len(after)}/{len(body)} with this corpus; "
          f"{sum(va in own for va in before)} of the {len(before)} prior gaps reached")
    pad = [va for va in body if 0x3c16640 <= va < END]
    check(after == [0x3c15f86] + pad, f"unvisited {[hex(v) for v in after]}")
    check(set(pads.values()) <= set(pad), "pads in the unvisited block")
    print("unvisited:", hex(0x3c15f86), "(finite product) and the", len(pad),
          "landing-pad instructions", hex(pad[0]), "..", hex(pad[-1]))
    for address in (BUILDER_REWARD, DISCOUNT, REFERRAL_REWARD):
        start, end = image.exact_fde(address)
        rows_ = cpu.decode_range(image, start, end)
        print(hex(start), sum(r.va in prior | own for r in rows_), "of", len(rows_), "helper instructions (union)")
    stops = sum(o[0] == "stop" for o in outputs)
    print(SHA, len(rows), "cases", len(rows) - stops, "returns", stops, "diverging", machine.steps, "steps")
    data = "".join(rows).encode()
    path = HERE / "residual.tsv"
    if args.write:
        path.write_bytes(data)
    check(path.read_bytes() == data, "residual fixture drift")
    print(hashlib.sha256(data).hexdigest(), path.name)
    print(controls(image, tasks, outputs), "of", len(CONTROLS), "instruction mutations detected")


if __name__ == "__main__":
    main()
