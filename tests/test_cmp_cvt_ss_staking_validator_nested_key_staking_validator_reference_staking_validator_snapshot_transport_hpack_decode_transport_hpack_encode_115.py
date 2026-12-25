import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402

MODS = (staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115,)


def f32bits(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class FakeMemory:
    def __init__(self):
        self.mem = {}

    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm, regs=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for index, value in xmm.items():
        machine.xmm[index] = value
    machine.step(dec(mod, raw))
    return machine


def vec(values):
    out = 0
    for i, v in enumerate(values):
        out |= (v if isinstance(v, int) else f32bits(v)) << (32 * i)
    return out


class CmpCvtSsTests(unittest.TestCase):
    def test_decode_forms(self):
        cases = [([0x0F, 0xC2, 0xC1, 1], "cmpps", 16),
                 ([0xF3, 0x0F, 0xC2, 0xC1, 2], "cmpss", 4),
                 ([0xF3, 0x0F, 0x2A, 0xC1], "cvtsi2ss", 4),
                 ([0xF3, 0x0F, 0x2C, 0xC1], "cvttss2si", 4),
                 ([0xF3, 0x0F, 0x2D, 0xC1], "cvtss2si", 4),
                 ([0xF2, 0x0F, 0x2D, 0xC1], "cvtsd2si", 4)]
        for mod in MODS:
            for raw, op, width in cases:
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, width)

    def test_cmpps_predicates(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                a = vec([1.0, 2.0, 0x7FC00000, 3.0])
                b = vec([2.0, 2.0, 1.0, 1.0])
                # lt, le, unord, neq lanes
                m = run(mod, [0x0F, 0xC2, 0xC1, 1], {0: a, 1: b})
                self.assertEqual(m.xmm[0],
                                 vec([0xFFFFFFFF, 0, 0, 0]))
                m = run(mod, [0x0F, 0xC2, 0xC1, 3], {0: a, 1: b})
                self.assertEqual(m.xmm[0],
                                 vec([0, 0, 0xFFFFFFFF, 0]))
                m = run(mod, [0x0F, 0xC2, 0xC1, 4], {0: a, 1: b})
                self.assertEqual(m.xmm[0], vec(
                    [0xFFFFFFFF, 0, 0xFFFFFFFF, 0xFFFFFFFF]))

    def test_cmpss_preserves_upper(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                upper = 0xAABBCCDD11223344 << 64 | 0x55667788 << 32
                a = upper | f32bits(1.0)
                m = run(mod, [0xF3, 0x0F, 0xC2, 0xC1, 2],
                        {0: a, 1: f32bits(2.0)})
                self.assertEqual(m.xmm[0], upper | 0xFFFFFFFF)

    def test_cvtsi2ss_and_back(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                upper = 0xAABBCCDD11223344 << 64 | 0x55667788 << 32
                m = run(mod, [0xF3, 0x0F, 0x2A, 0xC1],
                        {0: upper}, regs={1: (-7) & 0xFFFFFFFF})
                self.assertEqual(m.xmm[0], upper | f32bits(-7.0))
                # trunc vs round-to-nearest-even
                m = run(mod, [0xF3, 0x0F, 0x2C, 0xC1],
                        {1: f32bits(2.9)})
                self.assertEqual(m.regs[0] & 0xFFFFFFFF, 2)
                m = run(mod, [0xF3, 0x0F, 0x2D, 0xC1],
                        {1: f32bits(2.5)})
                self.assertEqual(m.regs[0] & 0xFFFFFFFF, 2)
                m = run(mod, [0xF3, 0x0F, 0x2D, 0xC1],
                        {1: f32bits(3.5)})
                self.assertEqual(m.regs[0] & 0xFFFFFFFF, 4)
                # NaN and overflow give the indefinite integer
                m = run(mod, [0xF3, 0x0F, 0x2C, 0xC1],
                        {1: 0x7FC00000})
                self.assertEqual(m.regs[0] & 0xFFFFFFFF, 0x80000000)
                m = run(mod, [0xF2, 0x0F, 0x2D, 0xC1],
                        {1: f64bits(-2.5)})
                self.assertEqual(m.regs[0] & 0xFFFFFFFF,
                                 (-2) & 0xFFFFFFFF)


if __name__ == "__main__":
    unittest.main()
