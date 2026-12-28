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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0xFF] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


UPPER = 0xAAAAAAAAAAAAAAAA << 64
SRC1 = UPPER | 0x1234567890ABCDEF


# masked vreducesd xmm1{k2}, xmm2, xmm3, imm8
def base(imm, z=0):
    return [0x62, 0xF3, 0xED, 0x0A | (z << 7), 0x57, 0xCB, imm]


OLD = 0xDEADBEEFCAFEBABE | (0x9999999999999999 << 64)


HIGH = [0x62, 0x53, 0xAD, 0x0F, 0x57, 0xCB, 25]  # xmm9{k7}, xmm10, xmm11, 25
MEM = [0x62, 0xF3, 0xED, 0x0A, 0x57, 0x08, 1]  # xmm1{k2}, xmm2, [rax], 1
LIG = [0x62, 0xF3, 0xED, 0x2A, 0x57, 0xCB, 0]  # L'L=01, same scalar
ALIAS1 = [0x62, 0xF3, 0xF5, 0x0A, 0x57, 0xCB, 0]  # xmm1{k2}, xmm1, xmm3, 0
ALIAS2 = [0x62, 0xF3, 0xED, 0x0A, 0x57, 0xC9, 0]  # xmm1{k2}, xmm2, xmm1, 0


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vreducesd", ("x", 1), ("x", 3), 2 | (2 << 12), 7, 16))
                row = dec(mod, base(25, z=1))
                self.assertEqual(row.cc, 2 | (25 << 4) | (2 << 12) | (1 << 15))
                row = dec(mod, [0x62, 0xF3, 0xED, 0x09, 0x57, 0xCB, 0])
                self.assertEqual(row.cc, 2 | (1 << 12))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | (25 << 4) | (7 << 12)))
                row = dec(mod, LIG)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vreducesd", ("x", 1), ("x", 3), 2 | (2 << 12)))
                # unmasked, z without mask, EVEX.b
                # SAE, L'L=11, V'=0, memory source,
                # pp none/F3/F2, W=0 (vreducess),
                # m-mmmm 00/0F/0F38, opcode 56,
                # dest/src2 xmm17, P1 reserved bit
                # clear, legacy prefix/REX
                for raw in ([0x62, 0xF3, 0xED, 0x08, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x88, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x1A, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x6A, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x02, 0x57, 0xCB, 0],
                            MEM,
                            [0x62, 0xF3, 0xEC, 0x0A, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0xEE, 0x0A, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0xEF, 0x0A, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x57, 0xCB, 0],
                            [0x62, 0xF0, 0xED, 0x0A, 0x57, 0xCB, 0],
                            [0x62, 0xF1, 0xED, 0x0A, 0x57, 0xCB, 0],
                            [0x62, 0xF2, 0xED, 0x0A, 0x57, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xE3, 0xED, 0x0A, 0x57, 0xCB, 0],
                            [0x62, 0xB3, 0xED, 0x0A, 0x57, 0xC9, 0],
                            [0x62, 0xF3, 0xE9, 0x0A, 0x57, 0xCB, 0],
                            [0x66, 0x62, 0xF3, 0xED, 0x0A, 0x57, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0xED, 0x0A, 0x57, 0xCB, 0]):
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
                        for raw, kval, low in (
                                (base(imm), 1, want),
                                (base(imm), 0, 0xDEADBEEFCAFEBABE),
                                (base(imm, z=1), 2, 0)):
                            m = run(mod, raw,
                                    {2: SRC1, 3: bits(value) | (0x5555 << 64),
                                     1: OLD}, k={2: kval})
                            self.assertEqual(m.xmm[1], UPPER | low,
                                             (value, imm, kval))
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
                    for raw, kval, low in (
                            (base(imm), 1, want),
                            (base(imm), 0, 0xDEADBEEFCAFEBABE),
                            (base(imm, z=1), 0, 0)):
                        m = run(mod, raw, {2: SRC1, 3: raw_bits, 1: OLD},
                                k={2: kval})
                        self.assertEqual(m.xmm[1], UPPER | low,
                                         (hex(raw_bits), imm, kval))
                # only writemask bit 0 matters
                for kval, low in ((0, 0xDEADBEEFCAFEBABE),
                                  (2, 0xDEADBEEFCAFEBABE),
                                  (0xFE, 0xDEADBEEFCAFEBABE),
                                  (3, 0xBFE0000000000000),
                                  (0xFF, 0xBFE0000000000000)):
                    m = run(mod, base(0), {2: SRC1, 3: bits(3.5), 1: OLD},
                            k={2: kval})
                    self.assertEqual(m.xmm[1], UPPER | low, kval)
                    m = run(mod, base(0, z=1),
                            {2: SRC1, 3: bits(3.5), 1: OLD}, k={2: kval})
                    self.assertEqual(m.xmm[1],
                                     UPPER | (low if kval & 1 else 0), kval)
                m = run(mod, LIG, {2: SRC1, 3: bits(3.7), 1: OLD}, k={2: 1})
                self.assertEqual(m.xmm[1], UPPER | 0xBFD3333333333330)
                m = run(mod, HIGH, {10: SRC1, 11: bits(3.7), 9: OLD}, k={7: 1})
                self.assertEqual(m.xmm[9], UPPER | 0x3FC99999999999A0)
                m = run(mod, HIGH, {10: SRC1, 11: bits(3.7), 9: OLD}, k={7: 0})
                self.assertEqual(m.xmm[9], UPPER | 0xDEADBEEFCAFEBABE)
                m = run(mod, ALIAS1, {1: SRC1, 3: bits(3.7)}, k={2: 1})
                self.assertEqual(m.xmm[1], UPPER | 0xBFD3333333333330)
                m = run(mod, ALIAS1, {1: SRC1, 3: bits(3.7)}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER | 0x1234567890ABCDEF)
                m = run(mod, [0x62, 0xF3, 0xF5, 0x8A, 0x57, 0xCB, 0],
                        {1: SRC1, 3: bits(3.7)}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER)
                m = run(mod, ALIAS2, {2: SRC1, 1: bits(3.7) | (0x5555 << 64)},
                        k={2: 1})
                self.assertEqual(m.xmm[1], UPPER | 0xBFD3333333333330)
                m = run(mod, ALIAS2, {2: SRC1, 1: bits(3.7) | (0x5555 << 64)},
                        k={2: 0})
                self.assertEqual(m.xmm[1], UPPER | bits(3.7))
                m = run(mod, [0x62, 0xF3, 0xED, 0x8A, 0x57, 0xC9, 0],
                        {2: SRC1, 1: bits(3.7)}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER)


if __name__ == "__main__":
    unittest.main()
