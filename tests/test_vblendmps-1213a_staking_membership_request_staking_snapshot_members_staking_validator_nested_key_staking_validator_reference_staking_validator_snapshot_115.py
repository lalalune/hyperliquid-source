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



# vblendmps xmm1, xmm2, xmm3
BASE = [0x62, 0xF2, 0x6D, 0x08, 0x65, 0xCB]
HIGH = [0x62, 0x52, 0x2D, 0x08, 0x65, 0xCB]  # xmm9, xmm10, xmm11
ALIAS1 = [0x62, 0xF2, 0x75, 0x08, 0x65, 0xCB]  # xmm1, xmm1, xmm3
ALIAS2 = [0x62, 0xF2, 0x6D, 0x08, 0x65, 0xC9]  # xmm1, xmm2, xmm1


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vblendmps", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                row = dec(mod, ALIAS1)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("x", 3), 1))
                # writemask, z, EVEX.b, L'L != 00, V'=0
                # (src1 xmm17), pp none/F3/F2, W=1
                # (vblendmpd), m-mmmm 00/0F/0F3A,
                # other opcode, dest/src2 xmm17,
                # memory/broadcast source,
                # legacy prefix/REX
                for raw in ([0x62, 0xF2, 0x6D, 0x09, 0x65, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x89, 0x65, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x65, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x65, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0x65, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x48, 0x65, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x68, 0x65, 0xCB],
                            [0x62, 0xF2, 0x75, 0x00, 0x65, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x65, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x65, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x65, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x65, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0x65, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x65, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x65, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x64, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x65, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x65, 0xC9],
                            [0x62, 0xF2, 0x6D, 0x08, 0x65, 0x08],
                            [0x62, 0xF2, 0x6D, 0x08, 0x65, 0x48, 0x01],
                            [0x62, 0xF2, 0x6D, 0x18, 0x65, 0x08],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x65, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x65, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: unmasked (aaa=0) dest is
        # src2 copied bit-exactly, src1 ignored
        cases = [
            ([0x3FC00000, 0x40000000, 0xC0400000, 0x3E800000],
             [0x11111111, 0x22222222, 0x33333333, 0x44444444]),
            ([0x7F800001, 0xFFC00001, 0x7F800000, 0xFF800000],
             [0x3F800000, 0x3F800000, 0x3F800000, 0x3F800000]),
            ([0x00000000, 0x80000000, 0x00000001, 0x007FFFFF],
             [0x7F7FFFFF, 0xFF7FFFFF, 0x00800000, 0x12345678]),
            ([0x12345678, 0x9ABCDEF0, 0x0F0F0F0F, 0xF0F0F0F0],
             [0x00000000, 0x00000000, 0x00000000, 0x00000000]),
            ([0x00000000, 0x00000000, 0x00000000, 0x00000000],
             [0x7F800001, 0xFFC00001, 0x80000000, 0x00000001]),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for src1, src2 in cases:
                    m = run(mod, BASE, {2: pack_bits(src1),
                                        3: pack_bits(src2),
                                        1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], pack_bits(src2))
                src1, src2 = cases[0]
                m = run(mod, HIGH, {10: pack_bits(src1),
                                    11: pack_bits(src2)})
                self.assertEqual(m.xmm[9], pack_bits(src2))
                # dest aliasing src1, then src2
                m = run(mod, ALIAS1, {1: pack_bits(src1),
                                      3: pack_bits(src2)})
                self.assertEqual(m.xmm[1], pack_bits(src2))
                self.assertEqual(m.xmm[3], pack_bits(src2))
                m = run(mod, ALIAS2, {2: pack_bits(src1),
                                      1: pack_bits(src2)})
                self.assertEqual(m.xmm[1], pack_bits(src2))
                self.assertEqual(m.xmm[2], pack_bits(src1))


if __name__ == "__main__":
    unittest.main()
