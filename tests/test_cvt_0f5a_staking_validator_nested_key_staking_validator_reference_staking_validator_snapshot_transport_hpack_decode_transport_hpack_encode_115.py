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


class Cvt5aTests(unittest.TestCase):
    def test_decode_forms(self):
        cases = [([0xF3, 0x0F, 0x5A, 0xC1], "cvtss2sd", 4, 4),
                 ([0xF2, 0x0F, 0x5A, 0xC1], "cvtsd2ss", 8, 4),
                 ([0x66, 0x0F, 0x5A, 0xC1], "cvtpd2ps", 16, 4),
                 ([0x0F, 0x5A, 0xC1], "cvtps2pd", 8, 3)]
        for mod in MODS:
            for raw, op, width, size in cases:
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual((ins.op, ins.a, ins.b, ins.width,
                                      ins.size),
                                     (op, ("x", 0), ("x", 1), width, size))

    def test_cvtss2sd_preserves_high_lane(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0xF3, 0x0F, 0x5A, 0xC1],
                        {0: UPPER, 1: f32bits(1.5)})
                self.assertEqual(m.xmm[0],
                                 (UPPER & ~((1 << 64) - 1)) | f64bits(1.5))
                mem = {0x1000 + i: b for i, b in
                        enumerate(struct.pack("<f", -2.25))}
                m = run(mod, [0xF3, 0x0F, 0x5A, 0x00],
                        {0: UPPER}, regs={0: 0x1000}, mem=mem)
                self.assertEqual(m.xmm[0],
                                 (UPPER & ~((1 << 64) - 1)) | f64bits(-2.25))

    def test_cvtsd2ss_preserves_upper_and_overflow(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0xF2, 0x0F, 0x5A, 0xC1],
                        {0: UPPER, 1: f64bits(0.1)})
                self.assertEqual(m.xmm[0], UPPER | f32bits(0.1))
                m = run(mod, [0xF2, 0x0F, 0x5A, 0xC1],
                        {0: UPPER, 1: f64bits(1e300)})
                self.assertEqual(m.xmm[0], UPPER | 0x7F800000)
                m = run(mod, [0xF2, 0x0F, 0x5A, 0xC1],
                        {0: UPPER, 1: f64bits(-1e300)})
                self.assertEqual(m.xmm[0], UPPER | 0xFF800000)

    def test_packed_forms(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                src = f64bits(1.5) | f64bits(-2.5) << 64
                m = run(mod, [0x66, 0x0F, 0x5A, 0xC1],
                        {0: (1 << 128) - 1, 1: src})
                self.assertEqual(m.xmm[0],
                                 f32bits(1.5) | f32bits(-2.5) << 32)
                src = f32bits(1.5) | f32bits(-2.5) << 32
                m = run(mod, [0x0F, 0x5A, 0xC1], {0: 0, 1: src})
                self.assertEqual(m.xmm[0],
                                 f64bits(1.5) | f64bits(-2.5) << 64)

    def test_snan_quieted_payload_kept(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0xF3, 0x0F, 0x5A, 0xC1],
                        {0: UPPER, 1: 0x7F800001})
                self.assertEqual(m.xmm[0] & ((1 << 64) - 1),
                                 (0x7FF << 52) | (1 << 51) | (1 << 29))
                m = run(mod, [0xF2, 0x0F, 0x5A, 0xC1],
                        {0: UPPER, 1: (0x7FF << 52) | (1 << 29)})
                self.assertEqual(m.xmm[0], UPPER | 0x7FC00001)


if __name__ == "__main__":
    unittest.main()
