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


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    if mem:
        machine.memory.mem.update(mem)
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for index, value in xmm.items():
        machine.xmm[index] = value
    machine.step(dec(mod, raw))
    return machine


UPPER = 0xAABBCCDD11223344 << 64 | 0x55667788 << 32


class PackedPsTests(unittest.TestCase):
    def vec(self, values):
        out = 0
        for i, v in enumerate(values):
            out |= (v if isinstance(v, int) else f32bits(v)) << (32 * i)
        return out

    def test_decode_forms(self):
        cases = [([0x0F, 0x58, 0xC1], "addps"), ([0x0F, 0x59, 0xC1], "mulps"),
                 ([0x0F, 0x5C, 0xC1], "subps"), ([0x0F, 0x5D, 0xC1], "minps"),
                 ([0x0F, 0x5E, 0xC1], "divps"), ([0x0F, 0x5F, 0xC1], "maxps"),
                 ([0x66, 0x0F, 0x5D, 0xC1], "minpd")]
        for mod in MODS:
            for raw, op in cases:
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual((ins.op, ins.a, ins.b, ins.width),
                                     (op, ("x", 0), ("x", 1), 16))

    def test_arithmetic_lanes(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                a = self.vec([1.5, -2.0, 0.5, 4.0])
                b = self.vec([0.5, 2.0, -0.5, 0.0])
                m = run(mod, [0x0F, 0x58, 0xC1], {0: a, 1: b})
                self.assertEqual(m.xmm[0], self.vec([2.0, 0.0, 0.0, 4.0]))
                m = run(mod, [0x0F, 0x5C, 0xC1], {0: a, 1: b})
                self.assertEqual(m.xmm[0], self.vec([1.0, -4.0, 1.0, 4.0]))
                m = run(mod, [0x0F, 0x59, 0xC1], {0: a, 1: b})
                self.assertEqual(m.xmm[0], self.vec([0.75, -4.0, -0.25, 0.0]))
                m = run(mod, [0x0F, 0x5E, 0xC1], {0: a, 1: b})
                self.assertEqual(m.xmm[0],
                                 self.vec([3.0, -1.0, -1.0, 0x7F800000]))

    def test_min_max_and_nan(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                a = self.vec([1.5, 2.5, 0x7FC00000, -0.0])
                b = self.vec([2.5, 1.5, 1.0, 0.0])
                m = run(mod, [0x0F, 0x5D, 0xC1], {0: a, 1: b})
                self.assertEqual(m.xmm[0], self.vec([1.5, 1.5, 1.0, 0.0]))
                m = run(mod, [0x0F, 0x5F, 0xC1], {0: a, 1: b})
                self.assertEqual(m.xmm[0], self.vec([2.5, 2.5, 1.0, 0.0]))
                # arithmetic NaN payload is carried and quieted
                m = run(mod, [0x0F, 0x58, 0xC1],
                        {0: self.vec([0x7F800001, 1.0, 1.0, 1.0]),
                          1: self.vec([1.0, 1.0, 1.0, 1.0])})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x7FC00001)

    def test_minpd(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                a = f64bits(1.5) | f64bits(2.5) << 64
                b = f64bits(2.5) | f64bits(1.5) << 64
                m = run(mod, [0x66, 0x0F, 0x5D, 0xC1], {0: a, 1: b})
                self.assertEqual(m.xmm[0],
                                 f64bits(1.5) | f64bits(1.5) << 64)


if __name__ == "__main__":
    unittest.main()
