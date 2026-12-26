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


# dest xmm1, SRC1 xmm2 (vvvv), r/m xmm3, imm8
CASES = {'vrangepd': [0x62, 0xF3, 0xED, 0x08, 0x50, 0xCB, 0x05],
         'vrangeps': [0x62, 0xF3, 0x6D, 0x08, 0x50, 0xCB, 0x05],
         'vrangesd': [0x62, 0xF3, 0xED, 0x08, 0x51, 0xCB, 0x05],
         'vrangess': [0x62, 0xF3, 0x6D, 0x08, 0x51, 0xCB, 0x05]}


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
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.cc, 2)
                    self.assertEqual(row.target, 5)
                    self.assertEqual(row.size, 7)
                    for bad in ([0x62, 0xF3, raw[2], 0x28, raw[4], 0xCB, 0x05],
                                [0x62, 0xF3, raw[2] & 0xFC, 0x08, raw[4], 0xCB, 0x05],
                                [0x62, 0xF2, raw[2], 0x08, raw[4], 0xCB, 0x05],
                                [0x62, 0xF3, raw[2], 0x0A, raw[4], 0xCB, 0x05],
                                [0x62, 0xF3, raw[2], 0x88, raw[4], 0xCB, 0x05],
                                [0x62, 0xF3, raw[2], 0x18, raw[4], 0xCB, 0x05],
                                [0x62, 0xF3, raw[2], 0x00, raw[4], 0xCB, 0x05],
                                [0x62, 0xE3, raw[2], 0x08, raw[4], 0xCB, 0x05],
                                [0x62, 0xB3, raw[2], 0x08, raw[4], 0xCB, 0x05]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0x53, 0xAD, 0x08, 0x50, 0xCB, 0xFF])
                self.assertEqual((row.a, row.b, row.cc, row.target),
                                 (("x", 9), ("x", 11), 10, 0xFF))
                row = dec(mod, [0x62, 0xF3, 0xED, 0x08, 0x50, 0x08, 0x01])
                self.assertEqual(row.b[0], "m")
                # EVEX disp8 scaled by operand size.
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x50, 0x48, 0x01, 0x02])
                self.assertEqual(row.b[4], 16)
                row = dec(mod, [0x62, 0xF3, 0xED, 0x08, 0x51, 0x48, 0x01, 0x01])
                self.assertEqual(row.b[4], 8)
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x51, 0x48, 0x01, 0x01])
                self.assertEqual(row.b[4], 4)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                def pd(imm, a, b):
                    raw = CASES["vrangepd"][:-1] + [imm]
                    return run(mod, raw, {1: 0, 2: a, 3: b}).xmm[1]
                a, b = d(-3.0, 3.0), d(2.0, -2.0)
                self.assertEqual(pd(4, a, b), d(-3.0, -2.0))
                self.assertEqual(pd(1, a, b), d(-2.0, 3.0))
                self.assertEqual(pd(10, a, b), d(2.0, 2.0))
                self.assertEqual(pd(15, a, b), d(-3.0, -3.0))
                self.assertEqual(pd(6, d(1.5, -0.0), d(-1.5, 0.0)),
                                 d(-1.5, -0.0))
                self.assertEqual(pd(7, d(1.5, -0.0), d(-1.5, 0.0)),
                                 d(1.5, 0.0))
                # Lone QNaN ignored, sign control still applies.
                qnan = 0x7FF8000000000001 | d(0.0, 3.0)
                self.assertEqual(pd(12, qnan, b), d(-2.0, -2.0))
                # SNaN returned quieted, sign control ignored.
                snan = d(0.0, 3.0) | 0x7FF4000000000001
                self.assertEqual(pd(15, a, snan),
                                 d(0.0, -3.0) | 0x7FFC000000000001)
                raw = CASES["vrangeps"][:-1] + [5]
                m = run(mod, raw, {1: 0, 2: f(-3.0, 3.0, -2.0, 2.0),
                                   3: f(2.0, -2.0, -3.0, 3.0)})
                self.assertEqual(m.xmm[1], f(2.0, 3.0, -2.0, 3.0))
                # Scalar: upper bits copied from SRC1, not dest.
                raw = CASES["vrangesd"][:-1] + [0]
                m = run(mod, raw, {1: d(9.0, 9.0), 2: d(-3.0, 111.0),
                                   3: d(2.0, 222.0)})
                self.assertEqual(m.xmm[1], d(-3.0, 111.0))
                raw = CASES["vrangess"][:-1] + [8]
                m = run(mod, raw, {1: f(9.0, 9.0, 9.0, 9.0),
                                   2: f(-3.0, 3.0, 2.0, 1.0),
                                   3: f(-2.0, 0.0, 0.0, 0.0)})
                self.assertEqual(m.xmm[1], f(3.0, 3.0, 2.0, 1.0))
                # Memory forms, incl. scaled disp8 for vrangesd.
                m = run(mod, [0x62, 0xF3, 0xED, 0x08, 0x50, 0x08, 0x04],
                        {1: 0, 2: a}, {0: 0x1000}, {0x1000: b})
                self.assertEqual(m.xmm[1], d(-3.0, -2.0))
                m = run(mod, [0x62, 0xF3, 0xED, 0x08, 0x51, 0x48, 0x01, 0x04],
                        {1: 0, 2: d(-3.0, 111.0)}, {0: 0x1000},
                        {0x1008: d(2.0, 0.0)})
                self.assertEqual(m.xmm[1], d(-3.0, 111.0))
                # Extended registers, imm8 high bits ignored.
                m = run(mod, [0x62, 0x53, 0xAD, 0x08, 0x50, 0xCB, 0xFF],
                        {9: 0, 10: a, 11: b})
                self.assertEqual(m.xmm[9], d(-3.0, -3.0))

if __name__ == "__main__":
    unittest.main()
