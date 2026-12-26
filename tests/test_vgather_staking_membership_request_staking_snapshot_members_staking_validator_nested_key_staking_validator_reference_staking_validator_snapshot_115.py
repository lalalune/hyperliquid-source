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


# dest xmm1, index xmm2, mask xmm3 (vvvv), base rax.
CASES = {'vpgatherdd': [0xC4, 0xE2, 0x61, 0x90, 0x0C, 0x90],
         'vpgatherdq': [0xC4, 0xE2, 0xE1, 0x90, 0x0C, 0xD0],
         'vpgatherqd': [0xC4, 0xE2, 0x61, 0x91, 0x0C, 0x90],
         'vpgatherqq': [0xC4, 0xE2, 0xE1, 0x91, 0x0C, 0xD0],
         'vgatherdps': [0xC4, 0xE2, 0x61, 0x92, 0x0C, 0x90],
         'vgatherdpd': [0xC4, 0xE2, 0xE1, 0x92, 0x0C, 0xD0],
         'vgatherqps': [0xC4, 0xE2, 0x61, 0x93, 0x0C, 0x90],
         'vgatherqpd': [0xC4, 0xE2, 0xE1, 0x93, 0x0C, 0xD0]}


def pack32(lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= (lane & 0xFFFFFFFF) << (32 * i)
    return value


def pack64(lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= (lane & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return value


PRESET = pack32([0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD])
MASK32 = pack32([0xFFFFFFFF, 0x80000001, 0x7FFFFFFF, 0])


class GatherTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.cc, 3)
                    scale = 8 if raw[5] == 0xD0 else 4
                    self.assertEqual(row.b,
                                     ("m", 0, 2, scale, 0, False))
                    self.assertEqual(row.size, 6)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Extended dest/index/mask/base, disp8.
                row = dec(mod, [0xC4, 0x02, 0x21, 0x92, 0x4C,
                                0x50, 0x10])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.b, ("m", 8, 10, 2, 16, False))
                self.assertEqual(row.cc, 11)
                self.assertEqual(row.size, 7)
                # No base, disp32; index xmm4 is a real index.
                row = dec(mod, [0xC4, 0xE2, 0x61, 0x92, 0x0C, 0x95,
                                0x00, 0x10, 0x00, 0x00])
                self.assertEqual(row.b,
                                 ("m", None, 2, 4, 0x1000, False))
                row = dec(mod, [0xC4, 0xE2, 0x61, 0x92, 0x0C, 0xA0])
                self.assertEqual(row.b, ("m", 0, 4, 4, 0, False))
                # L=1, register form, non-SIB r/m, and every
                # dest/mask/index overlap are rejected.
                for raw in ([0xC4, 0xE2, 0x65, 0x92, 0x0C, 0x90],
                            [0xC4, 0xE2, 0x61, 0x92, 0xCC, 0x90],
                            [0xC4, 0xE2, 0x61, 0x92, 0x08],
                            [0xC4, 0xE2, 0x71, 0x92, 0x0C, 0x90],
                            [0xC4, 0xE2, 0x69, 0x92, 0x0C, 0x90],
                            [0xC4, 0xE2, 0x61, 0x92, 0x14, 0x90]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        mem32 = {0x1000: pack32([0x1000, 0x1001, 0x1002, 0x1003])}
        mem64 = {0x1000: pack64([0x2000, 0x2001])}
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Dword index, dword data: mask top bits gate
                # lanes 0-1; lanes 2-3 keep the preset; mask
                # register is zeroed.
                for op in ("vgatherdps", "vpgatherdd"):
                    m = run(mod, CASES[op],
                            {1: PRESET,
                             2: pack32([1, 2, 3, 4]), 3: MASK32},
                            {0: 0x1000}, mem32)
                    self.assertEqual(
                        m.xmm[1],
                        pack32([0x1001, 0x1002,
                                0xCCCCCCCC, 0xDDDDDDDD]))
                    self.assertEqual(m.xmm[3], 0)
                # Dword index, qword data: low two indices,
                # qword mask; high qword keeps the preset.
                for op in ("vgatherdpd", "vpgatherdq"):
                    m = run(mod, CASES[op],
                            {1: PRESET,
                             2: pack32([1, 2, 3, 4]), 3: MASK32},
                            {0: 0x1000}, mem64)
                    self.assertEqual(
                        m.xmm[1],
                        pack64([0x2001,
                                0xDDDDDDDDCCCCCCCC]))
                    self.assertEqual(m.xmm[3], 0)
                # Qword index, dword data: low two dwords
                # gathered, upper half zeroed.
                for op in ("vgatherqps", "vpgatherqd"):
                    m = run(mod, CASES[op],
                            {1: PRESET, 2: pack64([1, 2]),
                             3: MASK32},
                            {0: 0x1000}, mem32)
                    self.assertEqual(
                        m.xmm[1], pack32([0x1001, 0x1002, 0, 0]))
                    self.assertEqual(m.xmm[3], 0)
                # Qword index, qword data.
                for op in ("vgatherqpd", "vpgatherqq"):
                    m = run(mod, CASES[op],
                            {1: PRESET, 2: pack64([1, 2]),
                             3: MASK32},
                            {0: 0x1000}, mem64)
                    self.assertEqual(
                        m.xmm[1],
                        pack64([0x2001,
                                0xDDDDDDDDCCCCCCCC]))
                    self.assertEqual(m.xmm[3], 0)
                # Negative dword indices are sign-extended.
                m = run(mod, CASES["vgatherdps"],
                        {1: PRESET,
                         2: pack32([-1, -2, -3, -4]),
                         3: (1 << 128) - 1},
                        {0: 0x1028},
                        {0x1010: pack32([0x10, 0x14, 0x18, 0x1C]),
                         0x1020: pack32([0x20, 0x24, 0x28, 0x2C])})
                self.assertEqual(
                    m.xmm[1], pack32([0x24, 0x20, 0x1C, 0x18]))
                # Extended registers execute: r8 base, xmm10
                # index (scale 2, disp 16), xmm11 mask, xmm9
                # dest; lane 0 index -4, other lanes index 0.
                m = run(mod, [0xC4, 0x02, 0x21, 0x92, 0x4C,
                              0x50, 0x10],
                        {9: PRESET, 10: pack32([-4, 0, 0, 0]),
                         11: (1 << 128) - 1},
                        {8: 0x1000},
                        {0x1000: pack32([0xA0, 0xA1, 0xA2, 0xA3]),
                         0x1010: pack32([0xB0, 0xB1, 0xB2, 0xB3])})
                self.assertEqual(
                    m.xmm[9],
                    pack32([0xA2, 0xB0, 0xB0, 0xB0]))
                self.assertEqual(m.xmm[11], 0)

if __name__ == "__main__":
    unittest.main()
