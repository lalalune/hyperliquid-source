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


# dest xmm1, r/m xmm3
CASES = {'vcvtps2udq': [0x62, 0xF1, 0x7C, 0x08, 0x79, 0xCB],
         'vcvtpd2udq': [0x62, 0xF1, 0xFC, 0x08, 0x79, 0xCB],
         'vcvttps2udq': [0x62, 0xF1, 0x7C, 0x08, 0x78, 0xCB],
         'vcvttpd2udq': [0x62, 0xF1, 0xFC, 0x08, 0x78, 0xCB],
         'vcvtudq2ps': [0x62, 0xF1, 0x7F, 0x08, 0x7A, 0xCB],
         'vcvtudq2pd': [0x62, 0xF1, 0x7E, 0x08, 0x7A, 0xCB]}


def d(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def f(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]


def pd(lo, hi):
    return d(lo) | d(hi) << 64


def ps(a, b, c, e):
    return f(a) | f(b) << 32 | f(c) << 64 | f(e) << 96


def udq(a, b, c=0, e=0):
    return a | b << 32 | c << 64 | e << 96


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.size, len(raw))
                    # L'L!=00, wrong pp, wrong map, writemask,
                    # zeroing, broadcast, R' extension and
                    # EVEX.vvvv!=1111b are not modelled.
                    for bad in ([raw[0], raw[1], raw[2], 0x28] + raw[4:],
                                [raw[0], raw[1], (raw[2] & 0xFC) | (0 if raw[4] == 0x7A else 1), 0x08] + raw[4:],
                                [raw[0], raw[1] ^ 1, raw[2], 0x08] + raw[4:],
                                [raw[0], raw[1], raw[2], 0x0A] + raw[4:],
                                [raw[0], raw[1], raw[2], 0x88] + raw[4:],
                                [raw[0], raw[1], raw[2], 0x18] + raw[4:],
                                [raw[0], raw[1] & ~0x10, raw[2], 0x08] + raw[4:],
                                [raw[0], raw[1], raw[2] & ~0x08, 0x08] + raw[4:]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0x51, 0x7C, 0x08, 0x79, 0xCB])
                self.assertEqual((row.a, row.b), (("x", 9), ("x", 11)))
                row = dec(mod, [0x62, 0xF1, 0xFC, 0x08, 0x79, 0x08])
                self.assertEqual(row.b[0], "m")
                row = dec(mod, [0x62, 0xF1, 0x7E, 0x08, 0x7A, 0x08])
                self.assertEqual(row.b[0], "m")

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Round to nearest even; negative past zero
                # gives the indefinite 0xFFFFFFFF.
                m = run(mod, CASES["vcvtps2udq"],
                        {3: ps(1.5, 2.5, -0.4, -1.5)})
                self.assertEqual(m.xmm[1], udq(2, 2, 0, 0xFFFFFFFF))
                m = run(mod, CASES["vcvtps2udq"],
                        {3: ps(0.5, -0.5, -0.6, 4294967296.0)})
                self.assertEqual(m.xmm[1], udq(0, 0, 0xFFFFFFFF, 0xFFFFFFFF))
                # NaN and infinity give 0xFFFFFFFF.
                m = run(mod, CASES["vcvtps2udq"],
                        {3: 0x7FC00001 | 0x7F800000 << 32
                            | 0xFF800000 << 64 | f(3.0) << 96})
                self.assertEqual(m.xmm[1],
                                 udq(0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 3))
                # Truncation.
                m = run(mod, CASES["vcvttps2udq"],
                        {3: ps(1.9, 2.9, -0.9, -1.0)})
                self.assertEqual(m.xmm[1], udq(1, 2, 0, 0xFFFFFFFF))
                # pd2udq: low 64 bits only, upper zeroed;
                # ties and the top of the range.
                m = run(mod, CASES["vcvtpd2udq"],
                        {3: pd(4294967294.5, 4294967295.4)})
                self.assertEqual(m.xmm[1], udq(4294967294, 4294967295))
                m = run(mod, CASES["vcvtpd2udq"],
                        {3: pd(4294967295.5, -0.5)})
                self.assertEqual(m.xmm[1], udq(0xFFFFFFFF, 0))
                m = run(mod, CASES["vcvttpd2udq"],
                        {3: pd(4294967295.9, -0.9)})
                self.assertEqual(m.xmm[1], udq(4294967295, 0))
                # udq2ps rounds to single; udq2pd is exact
                # and reads only the low two dwords.
                m = run(mod, CASES["vcvtudq2ps"],
                        {3: udq(16777217, 4294967295, 0, 1)})
                self.assertEqual(m.xmm[1],
                                 0x4B800000 | 0x4F800000 << 32
                                 | f(1.0) << 96)
                m = run(mod, CASES["vcvtudq2pd"],
                        {3: udq(16777217, 4294967295, 7, 7)})
                self.assertEqual(m.xmm[1],
                                 pd(16777217.0, 4294967295.0))
                # Memory r/m forms.
                m = run(mod, [0x62, 0xF1, 0xFC, 0x08, 0x79, 0x08],
                        {}, {0: 0x1000}, {0x1000: pd(12.5, 0.5)})
                self.assertEqual(m.xmm[1], udq(12, 0))
                m = run(mod, [0x62, 0xF1, 0x7E, 0x08, 0x7A, 0x08],
                        {}, {0: 0x1000},
                        {0x1000: udq(3, 4, 9, 9)})
                self.assertEqual(m.xmm[1], pd(3.0, 4.0))
                # Extended registers execute.
                m = run(mod, [0x62, 0x51, 0x7C, 0x08, 0x79, 0xCB],
                        {11: ps(1.5, 2.5, 3.5, 4.5)})
                self.assertEqual(m.xmm[9], udq(2, 2, 4, 4))

if __name__ == "__main__":
    unittest.main()
