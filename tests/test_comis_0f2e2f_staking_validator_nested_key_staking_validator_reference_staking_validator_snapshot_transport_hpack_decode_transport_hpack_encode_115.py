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


class ComisTests(unittest.TestCase):
    def flags(self, m):
        return (m.zf, m.pf, m.cf, m.of, m.sf, m.af)

    def test_decode_forms(self):
        cases = [([0x0F, 0x2E, 0xC1], "ucomiss", 4, 3),
                 ([0x0F, 0x2F, 0xC1], "comiss", 4, 3),
                 ([0x66, 0x0F, 0x2E, 0xC1], "ucomisd", 8, 4),
                 ([0x66, 0x0F, 0x2F, 0xC1], "comisd", 8, 4)]
        for mod in MODS:
            for raw, op, width, size in cases:
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual((ins.op, ins.a, ins.b, ins.width,
                                      ins.size),
                                     (op, ("x", 0), ("x", 1), width, size))

    def test_single_flags(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # less: CF=1 only; upper bits of xmm0 are ignored
                m = run(mod, [0x0F, 0x2E, 0xC1],
                        {0: UPPER | f32bits(1.5), 1: f32bits(2.5)})
                self.assertEqual(self.flags(m),
                                 (False, False, True, False, False, False))
                # greater: all clear (comiss form)
                m = run(mod, [0x0F, 0x2F, 0xC1],
                        {0: f32bits(2.5), 1: f32bits(1.5)})
                self.assertEqual(self.flags(m), (False,) * 6)
                # equal, including +0.0 vs -0.0: ZF=1 only
                m = run(mod, [0x0F, 0x2E, 0xC1],
                        {0: f32bits(0.0), 1: 0x80000000})
                self.assertEqual(self.flags(m),
                                 (True, False, False, False, False, False))
                # unordered (NaN source): ZF=PF=CF=1
                m = run(mod, [0x0F, 0x2F, 0xC1],
                        {0: f32bits(1.5), 1: 0x7FC00000})
                self.assertEqual(self.flags(m),
                                 (True, True, True, False, False, False))

    def test_single_memory_source(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                mem = {0x1000 + i: b for i, b in
                        enumerate(struct.pack("<f", 3.5))}
                m = run(mod, [0x0F, 0x2E, 0x00], {0: f32bits(3.5)},
                        regs={0: 0x1000}, mem=mem)
                self.assertEqual(self.flags(m),
                                 (True, False, False, False, False, False))

    def test_double_forms(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x66, 0x0F, 0x2F, 0xC1],
                        {0: f64bits(-1.5), 1: f64bits(2.5)})
                self.assertEqual(self.flags(m),
                                 (False, False, True, False, False, False))
                m = run(mod, [0x66, 0x0F, 0x2E, 0xC1],
                        {0: f64bits(float("nan")), 1: f64bits(1.0)})
                self.assertEqual(self.flags(m),
                                 (True, True, True, False, False, False))


if __name__ == "__main__":
    unittest.main()
