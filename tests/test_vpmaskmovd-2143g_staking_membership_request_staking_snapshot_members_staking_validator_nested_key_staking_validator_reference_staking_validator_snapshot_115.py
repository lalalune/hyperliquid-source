import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

MODS = (staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115,)

class FakeMemory:
    def __init__(self):
        self.mem = {}
    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")
    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vpmaskmovd xmm0, xmm1, [rax+16] load and the store form
# vpmaskmovd [rax+16], xmm1, xmm0 (mask xmm1 in VEX.vvvv)
LOAD = [0xC4, 0xE2, 0x71, 0x8C, 0x40, 0x10]
STORE = [0xC4, 0xE2, 0x71, 0x8E, 0x40, 0x10]


def pack32(values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))


# Mask sign bits 1,0,0,1: lane 0 selected by the sign bit
# alone, lane 1 zero, lane 2 has every bit but the sign
# bit set (not selected), lane 3 all ones (native vector).
MASK = pack32([0x80000000, 0x00000000, 0x7FFFFFFF, 0xFFFFFFFF])
MEM = pack32([0x11111111, 0x22222222, 0x33333333, 0x44444444])
SRC = pack32([0xA0A0A0A0, 0xB0B0B0B0, 0xC0C0C0C0, 0xD0D0D0D0])
SENTINEL = pack32([0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD])
LOAD_EXPECT = pack32([0x11111111, 0, 0, 0x44444444])
STORE_EXPECT = pack32([0xA0A0A0A0, 0x22222222, 0x33333333, 0xD0D0D0D0])


class GuardMemory(FakeMemory):
    # Raises if a guarded dword is touched at all, modelling
    # a guard page: selected lanes may be accessed, masked-off
    # lanes must not be read or written (native-verified).
    def __init__(self, guard):
        super().__init__()
        self.guard = guard

    def read(self, addr, count):
        if addr in self.guard:
            raise AssertionError("read of masked-off lane %#x" % addr)
        return super().read(addr, count)

    def write(self, addr, count, value):
        if addr in self.guard:
            raise AssertionError("write of masked-off lane %#x" % addr)
        super().write(addr, count, value)


def run_guard(mod, raw, xmm, regs, mem, guard):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = GuardMemory(guard)
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = True
    machine.pf = machine.af = True
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in regs.items():
        machine.regs[index] = value
    for addr, value in mem.items():
        FakeMemory.write(machine.memory, addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, LOAD)
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.width, row.size),
                                 ("vpmaskmovd", ("x", 0), "m", 16, 1, 16, 6))
                row = dec(mod, STORE)
                self.assertEqual((row.op, row.a[0], row.a[4], row.b,
                                  row.cc, row.width, row.size),
                                 ("vpmaskmovd", "m", 16, ("x", 0), 1, 16, 6))
                # Mask xmm0 (VEX.vvvv field 1111)
                row = dec(mod, [0xC4, 0xE2, 0x79, 0x8C, 0x40, 0x10])
                self.assertEqual((row.a, row.cc), (("x", 0), 0))
                # High registers: vpmaskmovd xmm9, xmm10,
                # [r11] and the store form (VEX.R dest/source,
                # VEX.vvvv mask, VEX.B base)
                row = dec(mod, [0xC4, 0x42, 0x29, 0x8C, 0x0B])
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 9), ("m", 11, None, 1, 0, False),
                                  10, 5))
                row = dec(mod, [0xC4, 0x42, 0x29, 0x8E, 0x0B])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 11, None, 1, 0, False),
                                  ("x", 9), 10))
                # Negative disp8 (unscaled), both directions
                for raw in ([0xC4, 0xE2, 0x71, 0x8C, 0x40, 0xF0],
                            [0xC4, 0xE2, 0x71, 0x8E, 0x40, 0xF0]):
                    row = dec(mod, raw)
                    self.assertEqual(row.a[4] if raw[3] == 0x8E
                                     else row.b[4], -16)
                # RIP-relative disp32 resolves to va+size+disp
                row = dec(mod, [0xC4, 0xE2, 0x71, 0x8C,
                                0x05, 0x10, 0x00, 0x00, 0x00])
                self.assertEqual(row.b, ("m", None, None, 1, 25, False))
                # L=1 VEX.256 form (valid on the CPU but no
                # ymm state in these modules), W=1
                # vpmaskmovq, pp none/F2/F3, m-mmmm 0F/0F3A/
                # none, other opcodes, a register r/m operand
                # (mod=3, #UD on the CPU), the 2-byte VEX form
                # (cannot encode 0F38), a legacy 66/F3 prefix
                # or REX before VEX, and the separate EVEX
                # form are rejected, load and store.
                for raw in ([0xC4, 0xE2, 0x75, 0x8C, 0x40, 0x10],
                            [0xC4, 0xE2, 0x75, 0x8E, 0x40, 0x10],
                            [0xC4, 0xE2, 0xF1, 0x8C, 0x40, 0x10],
                            [0xC4, 0xE2, 0xF1, 0x8E, 0x40, 0x10],
                            [0xC4, 0xE2, 0x70, 0x8C, 0x40, 0x10],
                            [0xC4, 0xE2, 0x72, 0x8C, 0x40, 0x10],
                            [0xC4, 0xE2, 0x73, 0x8E, 0x40, 0x10],
                            [0xC4, 0xE1, 0x71, 0x8C, 0x40, 0x10],
                            [0xC4, 0xE3, 0x71, 0x8C, 0x40, 0x10],
                            [0xC4, 0xE0, 0x71, 0x8E, 0x40, 0x10],
                            [0xC4, 0xE2, 0x71, 0x8D, 0x40, 0x10],
                            [0xC4, 0xE2, 0x71, 0x8F, 0x40, 0x10],
                            [0xC4, 0xE2, 0x71, 0x8C, 0xC0],
                            [0xC4, 0xE2, 0x71, 0x8E, 0xC0],
                            [0xC5, 0x71, 0x8C, 0x40, 0x10],
                            [0x66, 0xC4, 0xE2, 0x71, 0x8C, 0x40, 0x10],
                            [0xF3, 0xC4, 0xE2, 0x71, 0x8E, 0x40, 0x10],
                            [0x48, 0xC4, 0xE2, 0x71, 0x8C, 0x40, 0x10],
                            [0x62, 0xF2, 0x7D, 0x09, 0x8C, 0x40, 0x10]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="load-partial"):
                # Selected lanes copied, masked-off lanes
                # zeroed over a sentinel old dest (native).
                m = run(mod, LOAD, {0: SENTINEL, 1: MASK},
                        {0: 0x1000}, {0x1010: MEM})
                self.assertEqual(m.xmm[0], LOAD_EXPECT)
                self.assertEqual(m.xmm[1], MASK)
            with self.subTest(mod=mod.__name__, op="store-partial"):
                # Selected lanes written, masked-off memory
                # dwords and neighbouring bytes unchanged.
                m = run(mod, STORE, {0: SRC, 1: MASK},
                        {0: 0x1000}, {0x1010: MEM, 0x1020: MEM})
                self.assertEqual(m.memory.read(0x1010, 16), STORE_EXPECT)
                self.assertEqual(m.memory.read(0x1020, 16), MEM)
                self.assertEqual(m.xmm[0], SRC)
                self.assertEqual(m.xmm[1], MASK)
            with self.subTest(mod=mod.__name__, op="load-all-ones"):
                m = run(mod, LOAD, {0: SENTINEL, 1: (1 << 128) - 1},
                        {0: 0x1000}, {0x1010: MEM})
                self.assertEqual(m.xmm[0], MEM)
            with self.subTest(mod=mod.__name__, op="load-all-zero"):
                m = run(mod, LOAD, {0: SENTINEL, 1: 0},
                        {0: 0x1000}, {0x1010: MEM})
                self.assertEqual(m.xmm[0], 0)
            with self.subTest(mod=mod.__name__, op="store-all-zero"):
                m = run(mod, STORE, {0: SRC, 1: 0},
                        {0: 0x1000}, {0x1010: MEM})
                self.assertEqual(m.memory.read(0x1010, 16), MEM)
            with self.subTest(mod=mod.__name__, op="guard-load"):
                # Masked-off lanes 1 and 2 are guarded: any
                # access to them raises, as a guard page
                # would fault natively; flags preset True
                # stay True.
                m = run_guard(mod, LOAD, {0: SENTINEL, 1: MASK},
                              {0: 0x1000}, {0x1010: MEM},
                              {0x1014, 0x1018})
                self.assertEqual(m.xmm[0], LOAD_EXPECT)
                self.assertTrue(m.cf and m.zf and m.sf and m.of
                                and m.pf and m.af)
            with self.subTest(mod=mod.__name__, op="guard-store"):
                m = run_guard(mod, STORE, {0: SRC, 1: MASK},
                              {0: 0x1000}, {0x1010: MEM},
                              {0x1014, 0x1018})
                self.assertEqual(FakeMemory.read(m.memory, 0x1010, 16),
                                 STORE_EXPECT)
                self.assertTrue(m.cf and m.zf and m.sf and m.of
                                and m.pf and m.af)
            with self.subTest(mod=mod.__name__, op="guard-all-zero"):
                # All-zero mask: the whole operand is guarded
                # in both directions (native: no fault with
                # the address entirely in a guard page).
                guard = {0x1010, 0x1014, 0x1018, 0x101C}
                m = run_guard(mod, LOAD, {0: SENTINEL, 1: 0},
                              {0: 0x1000}, {}, guard)
                self.assertEqual(m.xmm[0], 0)
                m = run_guard(mod, STORE, {0: SRC, 1: 0},
                              {0: 0x1000}, {0x1010: MEM}, guard)
                self.assertEqual(FakeMemory.read(m.memory, 0x1010, 16),
                                 MEM)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x42, 0x29, 0x8C, 0x0B],
                        {9: SENTINEL, 10: MASK},
                        {11: 0x2000}, {0x2000: MEM})
                self.assertEqual(m.xmm[9], LOAD_EXPECT)
                m = run(mod, [0xC4, 0x42, 0x29, 0x8E, 0x0B],
                        {9: SRC, 10: MASK},
                        {11: 0x2000}, {0x2000: MEM})
                self.assertEqual(m.memory.read(0x2000, 16), STORE_EXPECT)
            with self.subTest(mod=mod.__name__, op="unaligned"):
                # vpmaskmovd xmm0, xmm1, [rax+1] (native)
                m = run(mod, [0xC4, 0xE2, 0x71, 0x8C, 0x40, 0x01],
                        {0: SENTINEL, 1: MASK},
                        {0: 0x1000}, {0x1001: MEM})
                self.assertEqual(m.xmm[0], LOAD_EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-dest-mask"):
                # Load dest xmm1 is also the mask:
                # c4 e2 71 8c 48 10
                m = run(mod, [0xC4, 0xE2, 0x71, 0x8C, 0x48, 0x10],
                        {1: MASK}, {0: 0x1000}, {0x1010: MEM})
                self.assertEqual(m.xmm[1], LOAD_EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src-mask"):
                # Store source xmm1 is also the mask:
                # c4 e2 71 8e 48 10; selected lanes take the
                # mask dwords themselves.
                m = run(mod, [0xC4, 0xE2, 0x71, 0x8E, 0x48, 0x10],
                        {1: MASK}, {0: 0x1000}, {0x1010: MEM})
                self.assertEqual(
                    m.memory.read(0x1010, 16),
                    pack32([0x80000000, 0x22222222,
                            0x33333333, 0xFFFFFFFF]))


if __name__ == "__main__":
    unittest.main()
