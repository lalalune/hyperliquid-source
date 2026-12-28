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


UPPER = 0xAAAAAAAAAAAAAAAA << 64
SRC1 = UPPER | 0x1234567890ABCDEF


# vreducesd xmm1, xmm2, xmm3, imm8
def base(imm):
    return [0x62, 0xF3, 0xED, 0x08, 0x57, 0xCB, imm]


HIGH = [0x62, 0x53, 0xAD, 0x08, 0x57, 0xCB, 25]  # xmm9, xmm10, xmm11, 25
MEM = [0x62, 0xF3, 0xED, 0x08, 0x57, 0x08, 1]  # xmm1, xmm2, [rax], 1
MEM8 = [0x62, 0xF3, 0xED, 0x08, 0x57, 0x48, 0x01, 2]  # [rax+8], 2
SIB = [0x62, 0xB3, 0xED, 0x08, 0x57, 0x0C, 0x01, 4]  # [rcx+r8], 4
LIG = [0x62, 0xF3, 0xED, 0x28, 0x57, 0xCB, 0]  # L'L=01, same scalar
ALIAS1 = [0x62, 0xF3, 0xF5, 0x08, 0x57, 0xCB, 0]  # xmm1, xmm1, xmm3, 0
ALIAS2 = [0x62, 0xF3, 0xED, 0x08, 0x57, 0xC9, 0]  # xmm1, xmm2, xmm1, 0


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vreducesd", ("x", 1), ("x", 3), 2, 7, 8))
                row = dec(mod, base(25))
                self.assertEqual(row.cc, 2 | (25 << 4))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | (25 << 4)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | (1 << 4)))
                row = dec(mod, MEM8)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 8, False), 2 | (2 << 4), 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2 | (4 << 4)))
                row = dec(mod, LIG)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vreducesd", ("x", 1), ("x", 3), 2))
                # writemask, z, EVEX.b, L'L=11, V'=0,
                # pp none/F3/F2, W=0 (vreducess),
                # m-mmmm 00/0F/0F38, opcode 56,
                # dest/src2 xmm17, P1 reserved bit
                # clear, legacy prefix/REX
                for raw in ([0x62, 0xF3, 0xED, 0x09, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x88, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x18, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x68, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x00, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0xEC, 0x08, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0xEE, 0x08, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0xEF, 0x08, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x08, 0x57, 0xCB, 0],
                            [0x62, 0xF0, 0xED, 0x08, 0x57, 0xCB, 0],
                            [0x62, 0xF1, 0xED, 0x08, 0x57, 0xCB, 0],
                            [0x62, 0xF2, 0xED, 0x08, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x08, 0x56, 0xCB, 0],
                            [0x62, 0xE3, 0xED, 0x08, 0x57, 0xCB, 0],
                            [0x62, 0xB3, 0xED, 0x08, 0x57, 0xC9, 0],
                            [0x62, 0xF3, 0xE9, 0x08, 0x57, 0xCB, 0],
                            [0x66, 0x62, 0xF3, 0xED, 0x08, 0x57, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0xED, 0x08, 0x57, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors; src1 upper qword merged
        cases = [(3.7, [(0, 0xBFD3333333333330), (1, 0x3FE6666666666668),
                        (2, 0xBFD3333333333330), (3, 0x3FE6666666666668),
                        (4, 0xBFD3333333333330), (7, 0xBFD3333333333330),
                        (9, 0x3FE6666666666668), (16, 0x3FC99999999999A0),
                        (17, 0x3FC99999999999A0), (18, 0xBFD3333333333330),
                        (32, 0xBFA9999999999980), (64, 0x3F89999999999A00),
                        (240, 0xBEE9999999980000), (255, 0xBEE9999999980000)]),
                 (-3.7, [(0, 0x3FD3333333333330), (1, 0x3FD3333333333330),
                         (2, 0xBFE6666666666668), (3, 0xBFE6666666666668),
                         (16, 0xBFC99999999999A0), (17, 0x3FD3333333333330),
                         (240, 0x3EE9999999980000)]),
                 (2.5, [(0, 0x3FE0000000000000), (2, 0xBFE0000000000000),
                        (16, 0), (17, 0x8000000000000000), (18, 0)]),
                 (3.5, [(0, 0xBFE0000000000000), (1, 0x3FE0000000000000),
                        (16, 0), (17, 0x8000000000000000)]),
                 (100.3, [(0, 0x3FD3333333333300), (2, 0xBFE6666666666680),
                          (16, 0xBFC9999999999A00), (32, 0x3FA9999999999800)]),
                 (0.4, [(0, 0x3FD999999999999A)]),
                 (1e20, [(0, 0), (1, 0x8000000000000000)])]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for value, imm_cases in cases:
                    for imm, want in imm_cases:
                        m = run(mod, base(imm),
                                {2: SRC1, 3: bits(value) | (0x5555 << 64),
                                 1: (1 << 128) - 1})
                        self.assertEqual(m.xmm[1], UPPER | want, (value, imm))
                # SNaN quieted, negative QNaN preserved,
                # signed inf gives +0, signed zero -0
                # only toward -inf
                for raw_bits, imm, want in [
                        (0x7FF0000000000001, 0, 0x7FF8000000000001),
                        (0xFFF8000000000001, 0, 0xFFF8000000000001),
                        (0x7FF0000000000000, 0, 0),
                        (0xFFF0000000000000, 1, 0),
                        (0, 0, 0), (0, 1, 0x8000000000000000),
                        (0x8000000000000000, 0, 0),
                        (0x8000000000000000, 1, 0x8000000000000000),
                        (0x8000000000000000, 2, 0),
                        # Denormals exact; directed
                        # subtraction rounding
                        (1, 0, 1), (1, 2, 0xBFEFFFFFFFFFFFFF),
                        (1, 18, 0xBFDFFFFFFFFFFFFF),
                        (0x000FFFFFFFFFFFFF, 0, 0x000FFFFFFFFFFFFF),
                        (0x000FFFFFFFFFFFFF, 2, 0xBFEFFFFFFFFFFFFF),
                        (0x8000000000000001, 1, 0x3FEFFFFFFFFFFFFF),
                        (0x7FEFFFFFFFFFFFFF, 0, 0),
                        (0x7FEFFFFFFFFFFFFF, 1, 0x8000000000000000)]:
                    m = run(mod, base(imm), {2: SRC1, 3: raw_bits})
                    self.assertEqual(m.xmm[1], UPPER | want, (hex(raw_bits), imm))
                m = run(mod, HIGH, {10: SRC1, 11: bits(3.7)})
                self.assertEqual(m.xmm[9], UPPER | 0x3FC99999999999A0)
                m = run(mod, MEM, {2: SRC1}, {0: 0x1000},
                        {0x1000: bits(3.7)})
                self.assertEqual(m.xmm[1], UPPER | 0x3FE6666666666668)
                m = run(mod, MEM8, {2: SRC1}, {0: 0x1000},
                        {0x1000: bits(9.5), 0x1008: bits(-3.7)})
                self.assertEqual(m.xmm[1], UPPER | 0xBFE6666666666668)
                m = run(mod, ALIAS1, {1: SRC1, 3: bits(3.7)})
                self.assertEqual(m.xmm[1], UPPER | 0xBFD3333333333330)
                m = run(mod, ALIAS2, {2: SRC1, 1: bits(3.7) | (0x5555 << 64)})
                self.assertEqual(m.xmm[1], UPPER | 0xBFD3333333333330)


if __name__ == "__main__":
    unittest.main()
