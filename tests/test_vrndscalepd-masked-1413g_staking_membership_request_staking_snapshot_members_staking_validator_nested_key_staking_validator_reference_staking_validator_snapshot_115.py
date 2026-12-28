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
    machine.k = [1] * 8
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


# vrndscalepd xmm1{k2}, xmm3, imm8 (merging); P2 = 0x08 | aaa
def base(imm, aaa=2, z=0):
    return [0x62, 0xF3, 0xFD, 0x08 | aaa | (z << 7), 0x09, 0xCB, imm]


HIGH = [0x62, 0x53, 0xFD, 0x0F, 0x09, 0xCB, 9]  # xmm9{k7}, xmm11, 9
MEM = [0x62, 0xF3, 0xFD, 0x09, 0x09, 0x08, 1]  # xmm1{k1}, [rax], 1
MEM16 = [0x62, 0xF3, 0xFD, 0x8B, 0x09, 0x48, 0x01, 2]  # {k3}{z} [rax+16], 2
ALIAS = [0x62, 0xF3, 0xFD, 0x09, 0x09, 0xC9, 0]  # xmm1{k1}, xmm1, 0


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= struct.unpack("<Q", struct.pack("<d", value))[0] << (64 * lane)
    return result


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


OLD = pack([111.0, 222.0])
SRC = pack([1.5, -0.4])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0x10))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vrndscalepd", ("x", 1), ("x", 3),
                                  0x10 | 2 << 8, 7, 16))
                row = dec(mod, base(0x10, aaa=2, z=1))
                self.assertEqual(row.cc, 0x10 | 2 << 8 | 1 << 11)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 9 | 7 << 8))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False),
                                  1 | 1 << 8))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False),
                                  2 | 3 << 8 | 1 << 11, 8))
                # unmasked aaa=0, z without mask, EVEX.b,
                # L'L != 00 (256/512/11), V'=0, pp none/F3/F2,
                # W=0, EVEX.vvvv != 1111, m-mmmm 00/0F/0F38,
                # opcode 08, dest/src xmm17, legacy/REX prefix
                for raw in ([0x62, 0xF3, 0xFD, 0x08, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x88, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x1A, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x2A, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x4A, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x6A, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x02, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFC, 0x0A, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFE, 0x0A, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFF, 0x0A, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xF5, 0x0A, 0x09, 0xCB, 0],
                            [0x62, 0xF0, 0xFD, 0x0A, 0x09, 0xCB, 0],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x09, 0xCB, 0],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x08, 0xCB, 0],
                            [0x62, 0xE3, 0xFD, 0x0A, 0x09, 0xCB, 0],
                            [0x62, 0xB3, 0xFD, 0x0A, 0x09, 0xC9, 0],
                            [0x66, 0x62, 0xF3, 0xFD, 0x0A, 0x09, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0xFD, 0x0A, 0x09, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old [111, 222], src [1.5, -0.4]
        merge = {0: [111.0, 222.0], 1: [2.0, 222.0],
                 2: [111.0, -0.0], 3: [2.0, -0.0]}
        zero = {0: [0.0, 0.0], 1: [2.0, 0.0],
                2: [0.0, -0.0], 3: [2.0, -0.0]}
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for k in range(4):
                    m = run(mod, base(0), {3: SRC, 1: OLD}, k={2: k})
                    self.assertEqual(m.xmm[1], pack(merge[k]), k)
                    m = run(mod, base(0, z=1), {3: SRC, 1: OLD}, k={2: k})
                    self.assertEqual(m.xmm[1], pack(zero[k]), k)
                # imm8 modes / fraction bits, both lanes on
                cases = [(1, [1.0, -1.0]), (2, [2.0, -0.0]),
                         (3, [1.0, -0.0]), (4, [2.0, -0.0]),
                         (0x10, [1.5, -0.5]), (0x11, [1.5, -0.5]),
                         (0xFF, [1.5, -13107 / 32768])]
                for imm, want in cases:
                    m = run(mod, base(imm), {3: SRC, 1: OLD}, k={2: 3})
                    self.assertEqual(m.xmm[1], pack(want), imm)
                m = run(mod, base(0x10), {3: SRC, 1: OLD}, k={2: 1})
                self.assertEqual(m.xmm[1], pack([1.5, 222.0]))
                m = run(mod, base(0x10), {3: SRC, 1: OLD}, k={2: 2})
                self.assertEqual(m.xmm[1], pack([111.0, -0.5]))
                # SNaN quieted only in masked-on lane
                nan = pack_bits([0x7FF0000000000001, 0xFFF8000000000000])
                m = run(mod, base(0), {3: nan, 1: OLD}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FF8000000000001, 0x406BC00000000000]))
                m = run(mod, base(0), {3: nan, 1: OLD}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x405BC00000000000, 0xFFF8000000000000]))
                m = run(mod, base(0, z=1), {3: nan, 1: OLD}, k={2: 0})
                self.assertEqual(m.xmm[1], 0)
                big = pack([4503599627370496.0, 1e300])
                m = run(mod, base(1), {3: big, 1: OLD}, k={2: 3})
                self.assertEqual(m.xmm[1], big)
                m = run(mod, HIGH, {11: SRC, 9: OLD}, k={7: 2})
                self.assertEqual(m.xmm[9], pack([111.0, -1.0]))
                m = run(mod, MEM, {1: OLD}, {0: 0x1000},
                        {0x1000: SRC}, k={1: 1})
                self.assertEqual(m.xmm[1], pack([1.0, 222.0]))
                m = run(mod, MEM16, {1: OLD}, {0: 0x1000},
                        {0x1000: pack([9.5, 9.5]), 0x1010: SRC}, k={3: 2})
                self.assertEqual(m.xmm[1], pack([0.0, -0.0]))
                # alias dest=src: merging k bit0 on keeps src high
                m = run(mod, ALIAS, {1: SRC}, k={1: 1})
                self.assertEqual(m.xmm[1], pack([2.0, -0.4]))
                m = run(mod, ALIAS, {1: SRC}, k={1: 0})
                self.assertEqual(m.xmm[1], SRC)


if __name__ == "__main__":
    unittest.main()
