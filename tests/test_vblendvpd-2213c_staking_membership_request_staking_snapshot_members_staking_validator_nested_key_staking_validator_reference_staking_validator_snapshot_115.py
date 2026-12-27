import pathlib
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


# vblendvpd xmm3, xmm1, xmm2, xmm4
CASE = [0xC4, 0xE3, 0x71, 0x4B, 0xDA, 0x40]


def pack64(values):
    return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(values))


# Native vectors: mask sign bits 1,0 select second,
# first source qword lanes; sNaN first-source lane
# and qNaN second-source lane copied bit-exact
# (flipped-mask case selects both NaN lanes).
SRC1 = pack64([0x7FF0000000000001, 0x4444444444444444])
SRC2 = pack64([0xAAAAAAAAAAAAAAAA, 0xFFF8000000000001])
MASK = pack64([0x8000000000000000, 0x7FFFFFFFFFFFFFFF])
EXPECT = pack64([0xAAAAAAAAAAAAAAAA, 0x4444444444444444])
MEMSRC = pack64([0x1010101010101010, 0x2020202020202020])
MEMEXPECT = pack64([0x1010101010101010, 0x4444444444444444])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vblendvpd", ("x", 3), ("x", 2), 1 | 4 << 4, 6))
                # imm8 low nibble ignored (native)
                row = dec(mod, [0xC4, 0xE3, 0x71, 0x4B, 0xDA, 0x41])
                self.assertEqual(row.cc, 1 | 4 << 4)
                # vblendvpd xmm11, xmm10, xmm9, xmm12
                row = dec(mod, [0xC4, 0x43, 0x29, 0x4B, 0xD9, 0xC0])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 9), 10 | 12 << 4))
                # Memory second source, disp8 unscaled
                row = dec(mod, [0xC4, 0xE3, 0x71, 0x4B, 0x58, 0x10, 0x40])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vblendvpd", ("x", 3), "m", 16,
                                  1 | 4 << 4, 7))
                row = dec(mod, [0xC4, 0xE3, 0x71, 0x4B, 0x58, 0xF0, 0x40])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # W=1, L=1, pp none/F2/F3, m-mmmm 0F38/0F/none,
                # opcode 4A vblendvps / other opcode, 2-byte
                # VEX, legacy prefix or REX before VEX, EVEX
                for raw in ([0xC4, 0xE3, 0xF1, 0x4B, 0xDA, 0x40],
                            [0xC4, 0xE3, 0x75, 0x4B, 0xDA, 0x40],
                            [0xC4, 0xE3, 0x70, 0x4B, 0xDA, 0x40],
                            [0xC4, 0xE3, 0x72, 0x4B, 0xDA, 0x40],
                            [0xC4, 0xE3, 0x73, 0x4B, 0xDA, 0x40],
                            [0xC4, 0xE2, 0x71, 0x4B, 0xDA, 0x40],
                            [0xC4, 0xE1, 0x71, 0x4B, 0xDA, 0x40],
                            [0xC4, 0xE0, 0x71, 0x4B, 0xDA, 0x40],
                            [0xC4, 0xE3, 0x71, 0x4A, 0xDA, 0x40],
                            [0xC4, 0xE3, 0x71, 0x14, 0xDA, 0x40],
                            [0xC5, 0x71, 0x4B, 0xDA, 0x40],
                            [0x66, 0xC4, 0xE3, 0x71, 0x4B, 0xDA, 0x40],
                            [0x48, 0xC4, 0xE3, 0x71, 0x4B, 0xDA, 0x40],
                            [0x62, 0xF3, 0x7D, 0x08, 0x4B, 0xDA, 0x40]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                m = run(mod, CASE, {1: SRC1, 2: SRC2, 3: 0, 4: MASK})
                self.assertEqual(m.xmm[3], EXPECT)
                self.assertEqual((m.xmm[1], m.xmm[2], m.xmm[4]),
                                 (SRC1, SRC2, MASK))
            with self.subTest(mod=mod.__name__, op="mask-flip"):
                flip = pack64([0x0000000000000000,
                               0xFFFFFFFFFFFFFFFF])
                m = run(mod, CASE, {1: SRC1, 2: SRC2, 4: flip})
                self.assertEqual(m.xmm[3], pack64(
                    [0x7FF0000000000001, 0xFFF8000000000001]))
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0xC4, 0xE3, 0x71, 0x4B, 0x58, 0x10, 0x40],
                        {1: SRC1, 4: MASK}, {0: 0x1000},
                        {0x1010: MEMSRC})
                self.assertEqual(m.xmm[3], MEMEXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x43, 0x29, 0x4B, 0xD9, 0xC0],
                        {9: SRC2, 10: SRC1, 12: MASK})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # vblendvpd xmm1, xmm1, xmm2, xmm4
                m = run(mod, [0xC4, 0xE3, 0x71, 0x4B, 0xCA, 0x40],
                        {1: SRC1, 2: SRC2, 4: MASK})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                # vblendvpd xmm2, xmm1, xmm2, xmm4
                m = run(mod, [0xC4, 0xE3, 0x71, 0x4B, 0xD2, 0x40],
                        {1: SRC1, 2: SRC2, 4: MASK})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-mask"):
                # vblendvpd xmm4, xmm1, xmm2, xmm4
                m = run(mod, [0xC4, 0xE3, 0x71, 0x4B, 0xE2, 0x40],
                        {1: SRC1, 2: SRC2, 4: MASK})
                self.assertEqual(m.xmm[4], EXPECT)


if __name__ == "__main__":
    unittest.main()
