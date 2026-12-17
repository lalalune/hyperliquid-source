#!/usr/bin/env python3
"""Rebuild probe.rs and compare two #115 staking bucket guards.

Uses the verifiers of batches 1 to 10, with the ThinLTO build of batch 6 and
the constant comparison of batch 10.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_10", HERE.parent / "RE-008-node115-staking-identity-batch-10/verify.py")
batch_10 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch_10)
batch_4, base = batch_10.batch_4, batch_10.base
require = base.require

PC32, PLT32, GOTPCREL = batch_10.PC32, base.PLT32, base.GOTPCREL
# subsd, ucomisd, punpckldq, subpd, mulsd, movsd, unpcklps, divsd, lea, movdqa, paddq
batch_4.OPCODES[PC32] = [b"\xf2\x0f\x5c\x0d", b"\x66\x0f\x2e\x05", b"\x66\x0f\x62\x0d",
    b"\x66\x0f\x5c\x0d", b"\xf2\x0f\x59\x05", b"\xf2\x0f\x10\x05", b"\x0f\x14\x0d", b"\xf2\x0f\x5e\x05",
    b"\x48\x8d\x0d", b"\x4c\x8d\x05", b"\x48\x8d\x15", b"\x66\x0f\x6f\x0d", b"\x66\x0f\xd4\x05"]
# mov, call
batch_4.OPCODES[GOTPCREL] = [b"\x48\x8b\x2d", b"\xff\x15", b"\x48\x8b\x3d", b"\x4c\x8b\x2d"]
TOP = 2.0 ** 64
VALUES = {0x459208: 0.99, 0x459010: float("inf"), 0x459090: TOP, 0x459360: TOP / 2,
          0x458D58: TOP - 2048, 0x458D50: 1e9}
CAPTURES = {0x4538B0: (0xD0, 0x180), 0x454B10: (0x88, 0x208)}
RECORD_AT = 0x64840B8
# Pointer slots and the functions or data they hold.
SLOTS = {0x64e0168: 0x64efc58, 0x64df498: 0x141e264, 0x64df9f0: 0x5c87d50, 0x64e01f8: 0x5bb59d0,
    0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64e1010: 0x1547530, 0x64e0f38: 0x5bb5650,
    0x64df4c0: 0x1680cab, 0x64e8d08: 0x4224b30}
# Both functions are instances of `BucketGuard::run`; what they call tells them apart.
SYMBOL = "BucketGuard3run"
INSTANCES = {"IterMut": "decay_staking_guard", "active_set": "stage_reward_guard"}


class Object(base.Object):
    """An object whose two `BucketGuard::run` symbols carry the names used here."""

    def __init__(self, data):
        super().__init__(data)
        names = {}
        for symbol, kind, section, *_ in self.symbols:
            if SYMBOL in symbol and kind == 2 and section:
                called = [row[3] for row in self.function(symbol)[1]]
                names[symbol] = next(name for callee, name in INSTANCES.items()
                                     if any(callee in other for other in called))
        self.symbols = [(names.get(s[0], s[0]), *s[1:]) for s in self.symbols]


base.Object = Object
base.HERE = HERE
base.FUNCTIONS = {
    "decay_staking_guard": (0x422a630, 0x422abe5, [
        (0x2E, PLT32, "Timespec3now", 0x5C842E0, "read the monotonic clock"),
        (0xFE, PLT32, "IterMut", 0x4506CB0, "map iterator step (contract)"),
        (0x134, PC32, ".LCPI", 0x459360, "2^63"),
        (0x153, PC32, ".LCPI", 0x458D58, "largest double below 2^64"),
        (0x167, PLT32, "IterMut", 0x4506CB0, "map iterator step (contract)"),
        (0x188, PC32, ".LCPI", 0x451210, "integer to float, exponents"),
        (0x190, PC32, ".LCPI", 0x450170, "integer to float, offsets"),
        (0x1A4, PC32, ".LCPI", 0x459208, "0.99"),
        (0x1AC, PC32, ".LCPI", 0x459010, "infinity"),
        (0x1BA, PC32, ".LCPI", 0x459090, "2^64"),
        (0x1C8, PC32, ".LCPI", 0x459090, "2^64"),
        (0x1DC, PLT32, "Timespec3now", 0x5C842E0, "read the monotonic clock"),
        (0x211, PLT32, "sub_timespec", 0x5C84210, "clock difference"),
        (0x228, PC32, ".LCPI", 0x459010, "infinity"),
        (0x235, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x26C, GOTPCREL, "handle_error", 0x64DF498, "capacity error"),
        (0x284, PC32, ".LCPI", 0x451210, "integer to float, exponents"),
        (0x28C, PC32, ".LCPI", 0x450170, "integer to float, offsets"),
        (0x2A0, PC32, ".LCPI", 0x458D50, "1e9"),
        (0x2AC, PC32, ".LCPI", 0x459010, "infinity"),
        (0x2B9, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x2D5, PC32, ".data.rel.ro", 0x6484010, "registry initializer vtable"),
        (0x2DC, PC32, ".data.rel.ro", 0x6484038, "LazyLock panic location"),
        (0x2F2, GOTPCREL, "Once4call", 0x64DF9F0, "registry one-time init"),
        (0x30E, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x31F, GOTPCREL, "lock_slow", 0x64E01F8, "contended lock (contract)"),
        (0x34F, GOTPCREL, "_rjem_malloc", 0x64DF480, "allocate the name"),
        (0x36A, GOTPCREL, "memcpy", 0x64DF508, "copy the name"),
        (0x3E0, GOTPCREL, "memcmp", 0x64DFB50, "memcmp, registry search"),
        (0x41A, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x447, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x491, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0, "release memory"),
        (0x4F8, PLT32, "or_make", 0x3704070, "observer get or create (contract)"),
        (0x4FF, PC32, ".data.rel.ro", 0x64840B8, "record location, bucket_guard.rs:118:21"),
        (0x513, GOTPCREL, "record_at", 0x64E1010, "record the time (contract)"),
        (0x570, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x578, GOTPCREL, "unlock_slow", 0x64E0F38, "contended unlock (contract)"),
        (0x59A, PLT32, "_Unwind_Resume", 0x63F0A50, "resume unwinding"),
        (0x5A1, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x5A9, GOTPCREL, "unlock_slow", 0x64E0F38, "contended unlock (contract)"),
        (0x5B1, GOTPCREL, "panic_in_cleanup", 0x64DF4C0, "panic while unwinding")]),
    "stage_reward_guard": (0x422c320, 0x422c95f, [
        (0x34, PLT32, "Timespec3now", 0x5C842E0, "read the monotonic clock"),
        (0x52, PLT32, "reward_rate", 0x3C38360, "reward rate, batch 12 (contract)"),
        (0x77, PLT32, "Rounds", 0x3BE6F50, "stakes of the round (contract)"),
        (0xA2, GOTPCREL, "active_set", 0x64E8D08, "active validators, 0x4224b30 (contract)"),
        (0xF8, PLT32, "Timespec3now", 0x5C842E0, "read the monotonic clock"),
        (0x132, PLT32, "sub_timespec", 0x5C84210, "clock difference"),
        (0x14B, PC32, ".LCPI", 0x459010, "infinity"),
        (0x154, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x177, PC32, ".LCPI", 0x451210, "integer to float, exponents"),
        (0x17F, PC32, ".LCPI", 0x450170, "integer to float, offsets"),
        (0x193, PC32, ".LCPI", 0x458D50, "1e9"),
        (0x19F, PC32, ".LCPI", 0x459010, "infinity"),
        (0x1AE, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x1DE, GOTPCREL, "handle_error", 0x64DF498, "capacity error"),
        (0x1F2, GOTPCREL, "_rjem_malloc", 0x64DF480, "allocate the name"),
        (0x20D, GOTPCREL, "memcpy", 0x64DF508, "copy the name"),
        (0x214, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x290, GOTPCREL, "memcmp", 0x64DFB50, "memcmp, registry search"),
        (0x2CA, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x2F6, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x343, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0, "release memory"),
        (0x39F, PLT32, "or_make", 0x3704070, "observer get or create (contract)"),
        (0x3A6, PC32, ".data.rel.ro", 0x64840B8, "record location, bucket_guard.rs:118:21"),
        (0x3BA, GOTPCREL, "record_at", 0x64E1010, "record the time (contract)"),
        (0x461, PC32, ".LCPI", 0x4538B0, "offsets of profiles and jailed"),
        (0x46D, PC32, ".LCPI", 0x454B10, "offsets of reserve and staged"),
        (0x4DD, PLT32, "from_iter", 0x3BCB810, "collect the rewards (contract)"),
        (0x515, PLT32, "4drop", 0x392CC20, "drop the active set"),
        (0x537, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0, "release memory"),
        (0x58B, PC32, ".data.rel.ro", 0x6484010, "registry initializer vtable"),
        (0x592, PC32, ".data.rel.ro", 0x6484038, "LazyLock panic location"),
        (0x5A2, GOTPCREL, "Once4call", 0x64DF9F0, "registry one-time init"),
        (0x5AE, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x5B9, GOTPCREL, "lock_slow", 0x64E01F8, "contended lock (contract)"),
        (0x5C5, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x5CD, GOTPCREL, "unlock_slow", 0x64E0F38, "contended unlock (contract)"),
        (0x5DE, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x5F3, PLT32, "drop_in_place", 0x42311A0, "drop the active set while unwinding"),
        (0x5FB, GOTPCREL, "panic_in_cleanup", 0x64DF4C0, "panic while unwinding"),
        (0x61C, PLT32, "drop_in_place", 0x4231BE0, "drop the result while unwinding"),
        (0x624, PLT32, "_Unwind_Resume", 0x63F0A50, "resume unwinding"),
        (0x62B, GOTPCREL, "OBSERVERS", 0x64E0168, "observer registry, 0x64efc58 (contract)"),
        (0x633, GOTPCREL, "unlock_slow", 0x64E0F38, "contended unlock (contract)"),
        (0x63B, GOTPCREL, "panic_in_cleanup", 0x64DF4C0, "panic while unwinding")]),
}
# Compiler data that must equal the node's.
batch_10.CONSTANTS.clear()
batch_10.CONSTANTS.update({("decay_staking_guard", at): size for at, size in {
    0x134: 8, 0x153: 8, 0x188: 16, 0x190: 16, 0x1a4: 8, 0x1ac: 8, 0x1ba: 8, 0x1c8: 8, 0x228: 8, 0x284: 16,
    0x28c: 16, 0x2a0: 8, 0x2ac: 8}.items()})
batch_10.CONSTANTS.update({("stage_reward_guard", at): size for at, size in {
    0x14b: 8, 0x177: 16, 0x17f: 16, 0x193: 8, 0x19f: 8, 0x461: 16, 0x46d: 16}.items()})
# Source edits that must stop the function, or its data, from matching.
DECAY, STAGE = "decay_staking_guard", "stage_reward_guard"
base.SOURCE_CONTROLS = [
    (DECAY, "gap as f64 * 0.99", "gap as f64 * 0.98"),
    (DECAY, "None => r.raw,", "None => r.decayed,"),
    (DECAY, ".unwrap_or(r.decayed)", ".unwrap_or(r.raw)"),
    (DECAY, "raw.checked_sub(r.decayed)", "decayed.checked_sub(r.raw)"),
    (DECAY, "if s.is_finite() { s } else { 0.0 }", "s"),
    (DECAY, ".record(1, s)", ".record(2, s)"),
    (DECAY, "#[cold]\n        fn lock_slow", "fn lock_slow"),
    (STAGE, "let rate = self.reward_rate(supply)?;", "let rate = self.reward_rate(supply).unwrap_or(0.0);"),
    (STAGE, "current(self.rewards.round)?", "current(self.rewards.round + 1)?"),
    (STAGE, "active_set(round, chain, self)", "active_set(round, 0, self)"),
    (STAGE, "b: [u64; 7],", "b: [u64; 8],"),
    (STAGE, "            let s = secs(start);\n", "            let s = secs(start) * 2.0;\n"),
    (STAGE, "if !self.due {", "if self.due {"),
]


def check_data(node):
    """Float constants, capture offsets, the record location and pointer slots named by the plan."""
    for at, value in VALUES.items():
        require(struct.unpack("<d", node.read(at, 8))[0] == value, f"constant {at:#x}")
    for at, pair in CAPTURES.items():
        require(struct.unpack("<2Q", node.read(at, 16)) == pair, f"capture offsets {at:#x}")
    length, *place = struct.unpack("<QII", node.read(RECORD_AT + 8, 16))
    require(place == [118, 21], "record location")
    require(node.read(node.relative(RECORD_AT), length) == b"base/src/bucket_guard.rs", "record file")
    for slot, target in SLOTS.items():
        require(node.relative(slot) == target, f"slot {slot:#x}")


if __name__ == "__main__":
    _node = base.Node()
    batch_4.check_slots(_node)
    check_data(_node)
    base.main()
