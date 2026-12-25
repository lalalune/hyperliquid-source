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


class ScalarSingleTests(unittest.TestCase):
    def test_decode_addss(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                ins = dec(mod, [0xF3, 0x0F, 0x58, 0xC1])
                self.assertEqual((ins.op, ins.a, ins.b, ins.width, ins.size),
                                 ("addss", ("x", 0), ("x", 1), 4, 4))

    def test_addss_preserves_upper_bits(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0xF3, 0x0F, 0x58, 0xC1],
                        {0: UPPER | f32bits(1.5), 1: f32bits(2.25)})
                self.assertEqual(m.xmm[0], UPPER | f32bits(3.75))

    def test_sub_mul_div_min_max(self):
        cases = [(0x5C, 5.5, 2.0, 3.5), (0x59, 1.5, 4.0, 6.0),
                 (0x5E, 7.0, 2.0, 3.5), (0x5D, 7.0, 2.0, 2.0),
                 (0x5F, 7.0, 2.0, 7.0)]
        for mod in MODS:
            for opcode, left, right, want in cases:
                with self.subTest(mod=mod.__name__, opcode=opcode):
                    m = run(mod, [0xF3, 0x0F, opcode, 0xC1],
                            {0: UPPER | f32bits(left), 1: f32bits(right)})
                    self.assertEqual(m.xmm[0], UPPER | f32bits(want))

    def test_addss_memory_source_and_div_zero(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                mem = {0x1000 + i: b for i, b in
                        enumerate(struct.pack("<f", 0.5))}
                m = run(mod, [0xF3, 0x0F, 0x58, 0x00],
                        {0: UPPER | f32bits(1.0)}, regs={0: 0x1000},
                        mem=mem)
                self.assertEqual(m.xmm[0], UPPER | f32bits(1.5))
                m = run(mod, [0xF3, 0x0F, 0x5E, 0xC1],
                        {0: UPPER | f32bits(1.0), 1: f32bits(0.0)})
                self.assertEqual(m.xmm[0], UPPER | 0x7F800000)

    def test_snan_is_quieted(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0xF3, 0x0F, 0x58, 0xC1],
                        {0: UPPER | 0x7F800001, 1: f32bits(1.0)})
                self.assertEqual(m.xmm[0], UPPER | 0x7FC00001)


if __name__ == "__main__":
    unittest.main()
