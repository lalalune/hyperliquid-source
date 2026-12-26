import pathlib
import struct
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


# dest xmm1, vvvv xmm2, r/m xmm3, imm8 (packed vreduc: vvvv
# reserved, r/m xmm2)
CASES = {'vfixupimmps': [0x62, 0xF3, 0x6D, 0x08, 0x54, 0xCB, 0x00],
         'vfixupimmpd': [0x62, 0xF3, 0xED, 0x08, 0x54, 0xCB, 0x00],
         'vfixupimmss': [0x62, 0xF3, 0x6D, 0x08, 0x55, 0xCB, 0x00],
         'vfixupimmsd': [0x62, 0xF3, 0xED, 0x08, 0x55, 0xCB, 0x00],
         'vreducps': [0x62, 0xF3, 0x7D, 0x08, 0x56, 0xCA, 0x00],
         'vreducpd': [0x62, 0xF3, 0xFD, 0x08, 0x56, 0xCA, 0x00],
         'vreducss': [0x62, 0xF3, 0x6D, 0x08, 0x57, 0xCB, 0x00],
         'vreducsd': [0x62, 0xF3, 0xED, 0x08, 0x57, 0xCB, 0x00]}


def d(lo, hi):
    return struct.unpack("<Q", struct.pack("<d", lo))[0] | struct.unpack("<Q", struct.pack("<d", hi))[0] << 64


def f(a, b, c, e):
    out = 0
    for i, v in enumerate((a, b, c, e)):
        out |= struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
    return out


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.size, 7)
                    self.assertEqual(row.target, 0)
                    for bad in ([0x62, 0xF3, raw[2], 0x28, raw[4], raw[5], 0],
                                [0x62, 0xF3, raw[2] & 0xFC, 0x08, raw[4], raw[5], 0],
                                [0x62, 0xF2, raw[2], 0x08, raw[4], raw[5], 0],
                                [0x62, 0xF3, raw[2], 0x09, raw[4], raw[5], 0],
                                [0x62, 0xF3, raw[2], 0x00, raw[4], raw[5], 0],
                                [0x62, 0xE3, raw[2], 0x08, raw[4], raw[5], 0],
                                [0x62, 0xB3, raw[2], 0x08, raw[4], raw[5], 0]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Packed vreduc requires reserved vvvv all ones.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x56, 0xCA, 0])
                row = dec(mod, [0x62, 0x53, 0x2D, 0x08, 0x54, 0xCB, 0xAB])
                self.assertEqual((row.a, row.b, row.cc, row.target),
                                 (("x", 9), ("x", 11), 10, 0xAB))
                # EVEX disp8 scaled by operand size.
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x54, 0x48, 0x01, 0])
                self.assertEqual(row.b[4], 16)
                row = dec(mod, [0x62, 0xF3, 0xED, 0x08, 0x55, 0x48, 0x01, 0])
                self.assertEqual(row.b[4], 8)
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x57, 0x48, 0x01, 0])
                self.assertEqual(row.b[4], 4)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # vfixupimmps: SRC2 lanes qnan, snan, -inf,
                # +1.0 classify 0,1,4,3; table nibbles pick
                # controls 0,1,4,10 in the matching slots.
                table_lane = 0 | (1 << 4) | (4 << 16) | (10 << 12)
                table = sum(table_lane << (32 * i) for i in range(4))
                src2 = (0x7FC12345 | 0x7F812345 << 32
                        | 0xFF800000 << 64
                        | struct.unpack("<I", struct.pack("<f", 1.0))[0] << 96)
                m = run(mod, CASES["vfixupimmps"],
                        {1: f(10.0, 20.0, 30.0, 40.0), 2: src2, 3: table})
                self.assertEqual(m.xmm[1], f(10.0, 0.0, 0.0, 1.0)
                                 | 0x7F812345 << 32 | 0xFF800000 << 64)
                # Positive finite (index 7) control 13 = pi/2,
                # negative finite (index 6) control 7 = -0.
                table = (13 << 28) | (7 << 24) << 32
                m = run(mod, CASES["vfixupimmps"],
                        {1: f(10.0, 20.0, 30.0, 40.0),
                         2: f(2.0, -2.0, 0.0, 0.0), 3: table})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF, 0x3FC90FDB)
                self.assertEqual((m.xmm[1] >> 32) & 0xFFFFFFFF, 0x80000000)
                # Scalar fixup: upper bits copied from SRC2.
                m = run(mod, CASES["vfixupimmss"],
                        {1: f(10.0, 20.0, 30.0, 40.0),
                         2: f(2.0, 3.0, 4.0, 5.0), 3: 7 << 28})
                self.assertEqual(m.xmm[1], 0x80000000 | f(0.0, 3.0, 4.0, 5.0))
                m = run(mod, CASES["vfixupimmpd"],
                        {1: d(10.0, 20.0), 2: d(2.0, 1.0),
                         3: (7 << 28) | (3 << 12) << 64})
                self.assertEqual(m.xmm[1],
                                 0x8000000000000000 | 0xFFF8000000000000 << 64)
                # vreducps imm8=0: subtract nearest integer.
                m = run(mod, CASES["vreducps"],
                        {1: 0, 2: f(1.75, -1.75, 10.3, 0.5)})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF,
                                 struct.unpack("<I", struct.pack("<f", -0.25))[0])
                self.assertEqual((m.xmm[1] >> 96) & 0xFFFFFFFF,
                                 struct.unpack("<I", struct.pack("<f", 0.5))[0])
                # imm8 floor mode and fraction bits, inf, snan.
                raw = CASES["vreducps"][:-1] + [0x21]
                m = run(mod, raw, {1: 0, 2: f(10.3, 1.0, 0.0, 0.0)
                                   | 0x7F800000 << 64 | 0x7F800001 << 96})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF, 0x3D4CCD00)
                self.assertEqual((m.xmm[1] >> 64) & 0xFFFFFFFF, 0x80000000)
                self.assertEqual((m.xmm[1] >> 96) & 0xFFFFFFFF, 0x7FC00001)
                # Scalar vreduc: upper bits from vvvv.
                m = run(mod, CASES["vreducsd"],
                        {1: d(9.0, 9.0), 2: d(0.0, 111.0), 3: d(2.75, 222.0)})
                self.assertEqual(m.xmm[1], d(-0.25, 111.0))
                m = run(mod, CASES["vreducpd"],
                        {1: 0, 2: d(1.75, -2.5)})
                self.assertEqual(m.xmm[1], d(-0.25, -0.5))
                # Memory table / source forms.
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x54, 0x08, 0],
                        {1: f(10.0, 20.0, 30.0, 40.0), 2: f(2.0, 2.0, 2.0, 2.0)},
                        {0: 0x1000}, {0x1000: sum((7 << 28) << (32 * i)
                                                  for i in range(4))})
                self.assertEqual(m.xmm[1],
                                 sum(0x80000000 << (32 * i) for i in range(4)))

if __name__ == "__main__":
    unittest.main()
