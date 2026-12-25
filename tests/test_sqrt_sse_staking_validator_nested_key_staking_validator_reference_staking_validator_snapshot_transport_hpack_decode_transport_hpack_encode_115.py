import math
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


class SqrtTests(unittest.TestCase):
    def test_decode_forms(self):
        cases = [([0xF2, 0x0F, 0x51, 0xC1], "sqrtsd", 8, 4),
                 ([0xF3, 0x0F, 0x51, 0xC1], "sqrtss", 4, 4),
                 ([0x66, 0x0F, 0x51, 0xC1], "sqrtpd", 16, 4),
                 ([0x0F, 0x51, 0xC1], "sqrtps", 16, 3)]
        for mod in MODS:
            for raw, op, width, size in cases:
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual((ins.op, ins.a, ins.b, ins.width,
                                      ins.size),
                                     (op, ("x", 0), ("x", 1), width, size))

    def test_sqrtsd_preserves_high_lane(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0xF2, 0x0F, 0x51, 0xC1],
                        {0: UPPER, 1: f64bits(2.0)})
                self.assertEqual(m.xmm[0],
                                 (UPPER & ~((1 << 64) - 1))
                                 | f64bits(math.sqrt(2.0)))

    def test_sqrtss_preserves_upper_bits_and_memory(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0xF3, 0x0F, 0x51, 0xC1],
                        {0: UPPER | f32bits(9.0), 1: f32bits(16.0)})
                self.assertEqual(m.xmm[0], UPPER | f32bits(4.0))
                mem = {0x1000 + i: b for i, b in
                        enumerate(struct.pack("<f", 25.0))}
                m = run(mod, [0xF3, 0x0F, 0x51, 0x00],
                        {0: UPPER}, regs={0: 0x1000}, mem=mem)
                self.assertEqual(m.xmm[0], UPPER | f32bits(5.0))

    def test_packed_forms(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                src = f64bits(9.0) | f64bits(16.0) << 64
                m = run(mod, [0x66, 0x0F, 0x51, 0xC1], {0: 0, 1: src})
                self.assertEqual(m.xmm[0],
                                 f64bits(3.0) | f64bits(4.0) << 64)
                src = sum(f32bits(v) << (32 * i)
                          for i, v in enumerate((1.0, 4.0, 9.0, 16.0)))
                m = run(mod, [0x0F, 0x51, 0xC1], {0: 0, 1: src})
                want = sum(f32bits(v) << (32 * i)
                           for i, v in enumerate((1.0, 2.0, 3.0, 4.0)))
                self.assertEqual(m.xmm[0], want)

    def test_negative_and_snan(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0xF2, 0x0F, 0x51, 0xC1],
                        {0: UPPER, 1: f64bits(-1.0)})
                self.assertEqual(m.xmm[0] & ((1 << 64) - 1),
                                 0xFFF8000000000000)
                m = run(mod, [0xF3, 0x0F, 0x51, 0xC1],
                        {0: UPPER, 1: 0x7F800001})
                self.assertEqual(m.xmm[0], UPPER | 0x7FC00001)
                m = run(mod, [0xF3, 0x0F, 0x51, 0xC1],
                        {0: UPPER, 1: f32bits(-4.0)})
                self.assertEqual(m.xmm[0], UPPER | 0xFFC00000)


if __name__ == "__main__":
    unittest.main()
