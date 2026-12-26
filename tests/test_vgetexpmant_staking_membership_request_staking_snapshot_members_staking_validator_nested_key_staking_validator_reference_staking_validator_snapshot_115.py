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


# dest xmm1, scalar SRC1 xmm2 (vvvv), r/m xmm3, vgetmant imm8 0x0b
CASES = {'vgetexppd': [0x62, 0xF2, 0xFD, 0x08, 0x42, 0xCB],
         'vgetexpps': [0x62, 0xF2, 0x7D, 0x08, 0x42, 0xCB],
         'vgetexpsd': [0x62, 0xF2, 0xED, 0x08, 0x43, 0xCB],
         'vgetexpss': [0x62, 0xF2, 0x6D, 0x08, 0x43, 0xCB],
         'vgetmantpd': [0x62, 0xF3, 0xFD, 0x08, 0x26, 0xCB, 0x0B],
         'vgetmantps': [0x62, 0xF3, 0x7D, 0x08, 0x26, 0xCB, 0x0B],
         'vgetmantsd': [0x62, 0xF3, 0xED, 0x08, 0x27, 0xCB, 0x0B],
         'vgetmantss': [0x62, 0xF3, 0x6D, 0x08, 0x27, 0xCB, 0x0B]}


def d(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def f(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]


def pd(lo, hi):
    return d(lo) | d(hi) << 64


def ps(a, b, c, e):
    return f(a) | f(b) << 32 | f(c) << 64 | f(e) << 96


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
                    if op.endswith(("sd", "ss")):
                        self.assertEqual(row.cc, 2)
                    if "mant" in op:
                        self.assertEqual(row.target, 0x0B)
                    # L'L!=00, pp!=66, wrong map, writemask,
                    # zeroing, broadcast and R' extension are
                    # not modelled.
                    for bad in ([raw[0], raw[1], raw[2], 0x28] + raw[4:],
                                [raw[0], raw[1], raw[2] & 0xFC, 0x08] + raw[4:],
                                [raw[0], raw[1] ^ 1, raw[2], 0x08] + raw[4:],
                                [raw[0], raw[1], raw[2], 0x0A] + raw[4:],
                                [raw[0], raw[1], raw[2], 0x88] + raw[4:],
                                [raw[0], raw[1], raw[2], 0x18] + raw[4:],
                                [raw[0], raw[1] & ~0x10, raw[2], 0x08] + raw[4:]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
                    if op.endswith(("pd", "ps")):
                        # Packed EVEX.vvvv must be 1111b.
                        bad = [raw[0], raw[1], raw[2] & ~0x08, 0x08] + raw[4:]
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0x52, 0xFD, 0x08, 0x42, 0xCB])
                self.assertEqual((row.a, row.b), (("x", 9), ("x", 11)))
                row = dec(mod, [0x62, 0x53, 0xFD, 0x08, 0x26, 0xCB, 0x05])
                self.assertEqual((row.a, row.b, row.target),
                                 (("x", 9), ("x", 11), 5))
                row = dec(mod, [0x62, 0xF2, 0xFD, 0x08, 0x42, 0x08])
                self.assertEqual(row.b[0], "m")
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x27, 0x08, 0x03])
                self.assertEqual((row.b[0], row.target), ("m", 3))

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # vgetexp packed: exponent, -inf for zero,
                # +inf for inf, denormal normalised.
                m = run(mod, CASES["vgetexppd"], {3: pd(12.0, 0.5)})
                self.assertEqual(m.xmm[1], pd(3.0, -1.0))
                m = run(mod, CASES["vgetexppd"],
                        {3: d(0.0) | 0xFFF0000000000000 << 64})
                self.assertEqual(m.xmm[1],
                                 0xFFF0000000000000 | 0x7FF0000000000000 << 64)
                m = run(mod, CASES["vgetexppd"],
                        {3: 1 | 0x7FF0000000001234 << 64})
                self.assertEqual(m.xmm[1],
                                 d(-1074.0) | 0x7FF8000000001234 << 64)
                m = run(mod, CASES["vgetexpps"],
                        {3: ps(12.0, -12.0, 0.0, 1.5)})
                self.assertEqual(m.xmm[1],
                                 f(3.0) | f(3.0) << 32 | 0xFF800000 << 64)
                # Scalar merge from SRC1 (xmm2).
                m = run(mod, CASES["vgetexpsd"],
                        {2: pd(111.0, 222.0), 3: pd(12.0, 999.0)})
                self.assertEqual(m.xmm[1], pd(3.0, 222.0))
                m = run(mod, CASES["vgetexpss"],
                        {2: ps(11.0, 22.0, 33.0, 44.0),
                         3: ps(12.0, 97.0, 98.0, 99.0)})
                self.assertEqual(m.xmm[1], ps(3.0, 22.0, 33.0, 44.0))
                # vgetmant imm0 [1,2) source sign; imm1
                # [0.5,2) parity; imm2 [0.5,1); imm3
                # [0.75,1.5); sign controls in imm8[3:2].
                def mant(raw, src):
                    return run(mod, raw, {2: pd(111.0, 222.0), 3: src}).xmm[1]
                base = CASES["vgetmantpd"][:-1]
                self.assertEqual(mant(base + [0], pd(12.0, -12.0)),
                                 pd(1.5, -1.5))
                self.assertEqual(mant(base + [1], pd(12.0, 6.0)),
                                 pd(0.75, 1.5))
                self.assertEqual(mant(base + [2], pd(1.5, 1.0)),
                                 pd(0.75, 0.5))
                self.assertEqual(mant(base + [3], pd(1.25, 1.75)),
                                 pd(1.25, 0.875))
                self.assertEqual(mant(base + [4], pd(-12.0, 12.0)),
                                 pd(1.5, 1.5))
                self.assertEqual(mant(base + [8], pd(12.0, -12.0)),
                                 d(1.5) | 0xFFF8000000000000 << 64)
                self.assertEqual(mant(base + [12], pd(0.0, -0.0)),
                                 pd(1.0, 1.0))
                self.assertEqual(mant(base + [8], pd(0.0, -0.0)),
                                 pd(1.0, -1.0))
                self.assertEqual(mant(base + [0], 1 | d(1.0) << 64),
                                 pd(1.0, 1.0))
                m = run(mod, CASES["vgetmantps"][:-1] + [4],
                        {3: ps(-12.0, 12.0, 0.0, -0.0)})
                self.assertEqual(m.xmm[1], ps(1.5, 1.5, 1.0, 1.0))
                # Scalar vgetmant merge (imm0).
                m = run(mod, CASES["vgetmantsd"][:-1] + [0],
                        {2: pd(111.0, 222.0), 3: pd(12.0, 999.0)})
                self.assertEqual(m.xmm[1], pd(1.5, 222.0))
                m = run(mod, CASES["vgetmantss"][:-1] + [0],
                        {2: ps(11.0, 22.0, 33.0, 44.0),
                         3: ps(12.0, 97.0, 98.0, 99.0)})
                self.assertEqual(m.xmm[1], ps(1.5, 22.0, 33.0, 44.0))
                # Memory r/m forms.
                m = run(mod, [0x62, 0xF2, 0xFD, 0x08, 0x42, 0x08],
                        {}, {0: 0x1000}, {0x1000: pd(12.0, 0.5)})
                self.assertEqual(m.xmm[1], pd(3.0, -1.0))
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x27, 0x08, 0x00],
                        {2: ps(11.0, 22.0, 33.0, 44.0)}, {0: 0x1000},
                        {0x1000: ps(12.0, 0.0, 0.0, 0.0)})
                self.assertEqual(m.xmm[1], ps(1.5, 22.0, 33.0, 44.0))
                # Extended registers execute.
                m = run(mod, [0x62, 0x52, 0xFD, 0x08, 0x42, 0xCB],
                        {11: pd(12.0, 0.5)})
                self.assertEqual(m.xmm[9], pd(3.0, -1.0))

if __name__ == "__main__":
    unittest.main()
