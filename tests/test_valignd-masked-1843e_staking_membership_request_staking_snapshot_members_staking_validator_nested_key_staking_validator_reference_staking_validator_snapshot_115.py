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


# valignd xmm1{k2}, xmm2, xmm3, imm8 (merging / zeroing)
def base(z=0, imm=1):
    return [0x62, 0xF3, 0x6D, 0x8A if z else 0x0A, 0x03, 0xCB, imm]


HIGH = [0x62, 0x53, 0x2D, 0x0F, 0x03, 0xCB, 0x05]  # xmm9{k7}, xmm10, xmm11, 5
MEM = [0x62, 0xF3, 0x6D, 0x0A, 0x03, 0x08, 0x03]  # xmm1{k2}, xmm2, [rax], 3
MEM16 = [0x62, 0xF3, 0x6D, 0x8A, 0x03, 0x48, 0x01, 0x02]  # {z} [rax+16], 2
SIB = [0x62, 0xB3, 0x6D, 0x0B, 0x03, 0x0C, 0x01, 0x01]  # {k3} [rcx+r8], 1
ALIAS1 = [0x62, 0xF3, 0x6D, 0x0A, 0x03, 0xD3, 0x01]  # xmm2{k2}, xmm2, xmm3, 1
ALIAS1_Z = [0x62, 0xF3, 0x6D, 0x8A, 0x03, 0xD3, 0x01]
ALIAS2 = [0x62, 0xF3, 0x6D, 0x0A, 0x03, 0xDB, 0x01]  # xmm3{k2}, xmm2, xmm3, 1
ALIAS2_Z = [0x62, 0xF3, 0x6D, 0x8A, 0x03, 0xDB, 0x01]


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


def pack_words(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (16 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("valignd", ("x", 1), ("x", 3), 2 | 1 << 4 | 2 << 12, 7, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 1 << 4 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 5 << 4 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 3 << 4 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 | 2 << 4 | 2 << 12 | 1 << 15, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2 | 1 << 4 | 3 << 12))
                # unmasked, z without mask, EVEX.b, L'L, V'=0,
                # pp none/F3/F2, W=1 (valignq), m-mmmm
                # 00/0F/0F38, opcode 04, dest/src2 xmm17/19,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF3, 0x6D, 0x08, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6D, 0x88, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6D, 0x1A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6D, 0x2A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6D, 0x4A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6D, 0x6A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6D, 0x02, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6C, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6E, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6F, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0xED, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x04, 0xCB, 0x01],
                            [0x62, 0xE3, 0x6D, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xB3, 0x6D, 0x0A, 0x03, 0xCB, 0x01],
                            [0x66, 0x62, 0xF3, 0x6D, 0x0A, 0x03, 0xCB, 0x01],
                            [0x48, 0x62, 0xF3, 0x6D, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF7, 0x6D, 0x0A, 0x03, 0xCB, 0x01]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src1 dwords 10, 11, 12, 13
        # concatenated above src2 dwords 20, 21, 22,
        # 23; count is imm8[1:0] only (imm8=4/8 act
        # as 0, imm8=5 as 1, imm8=255 as 3, no zero
        # fill). Writemask is per dword lane; clear
        # lanes keep old dest merging or zero
        # zeroing.
        s1 = pack_bits([10, 11, 12, 13])
        s2 = pack_bits([20, 21, 22, 23])
        old = pack_bits([0xA0, 0xA1, 0xA2, 0xA3])
        oldw = [0xA0, 0xA1, 0xA2, 0xA3]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(imm=0), 0xF, [20, 21, 22, 23]),
                        (base(imm=1), 0xF, [21, 22, 23, 10]),
                        (base(z=1, imm=1), 0xF, [21, 22, 23, 10]),
                        (base(imm=2), 0xF, [22, 23, 10, 11]),
                        (base(imm=3), 0xF, [23, 10, 11, 12]),
                        # count wraparound, no zero fill
                        (base(imm=4), 0xF, [20, 21, 22, 23]),
                        (base(imm=5), 0xF, [21, 22, 23, 10]),
                        (base(imm=8), 0xF, [20, 21, 22, 23]),
                        (base(imm=255), 0xF, [23, 10, 11, 12]),
                        (base(), 0, oldw),
                        (base(z=1), 0, [0] * 4),
                        (base(), 0x5, [21, 0xA1, 23, 0xA3]),
                        (base(z=1), 0x5, [21, 0, 23, 0]),
                        (base(), 0xA, [0xA0, 22, 0xA2, 10]),
                        (base(z=1), 0xA, [0, 22, 0, 10]),
                        # mask bits above lane 3 ignored
                        (base(), 0x10, oldw),
                        (base(z=1), 0x10, [0] * 4),
                        (base(), 0x1F, [21, 22, 23, 10]),
                        (base(), 0xFFFF, [21, 22, 23, 10])):
                    m = run(mod, raw, {1: old, 2: s1, 3: s2}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_bits(want), (raw, mask))
                m = run(mod, HIGH, {9: old, 10: s1, 11: s2}, k={7: 0x5})
                self.assertEqual(m.xmm[9], pack_bits([21, 0xA1, 23, 0xA3]))
                m = run(mod, MEM, {1: old, 2: s1}, {0: 0x1000},
                        {0x1000: s2}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits([23, 0xA1, 11, 0xA3]))
                m = run(mod, MEM16, {1: old, 2: s1}, {0: 0x1000},
                        {0x1000: pack_bits([0, 0, 0, 0]),
                         0x1010: s2}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits([22, 0, 10, 0]))
                m = run(mod, SIB, {1: old, 2: s1}, {1: 0x1000, 8: 0},
                        {0x1000: s2}, k={3: 0x5})
                self.assertEqual(m.xmm[1], pack_bits([21, 0xA1, 23, 0xA3]))
                # alias dest = first source (native)
                m = run(mod, ALIAS1, {2: s1, 3: s2}, k={2: 0x5})
                self.assertEqual(m.xmm[2], pack_bits([21, 11, 23, 13]))
                m = run(mod, ALIAS1, {2: s1, 3: s2}, k={2: 0})
                self.assertEqual(m.xmm[2], s1)
                m = run(mod, ALIAS1_Z, {2: s1, 3: s2}, k={2: 0x5})
                self.assertEqual(m.xmm[2], pack_bits([21, 0, 23, 0]))
                # alias dest = second source (native)
                m = run(mod, ALIAS2, {2: s1, 3: s2}, k={2: 0x5})
                self.assertEqual(m.xmm[3], pack_bits([21, 21, 23, 23]))
                m = run(mod, ALIAS2, {2: s1, 3: s2}, k={2: 0xF})
                self.assertEqual(m.xmm[3], pack_bits([21, 22, 23, 10]))
                m = run(mod, ALIAS2_Z, {2: s1, 3: s2}, k={2: 0x5})
                self.assertEqual(m.xmm[3], pack_bits([21, 0, 23, 0]))



if __name__ == "__main__":
    unittest.main()
