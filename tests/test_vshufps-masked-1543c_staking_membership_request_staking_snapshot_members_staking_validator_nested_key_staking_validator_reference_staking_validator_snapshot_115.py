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



# vshufps xmm1{k2}, xmm2, xmm3, imm8 (merging / zeroing)
def base(imm, z=0):
    return [0x62, 0xF1, 0x6C, 0x8A if z else 0x0A, 0xC6, 0xCB, imm]


HIGH = [0x62, 0x51, 0x2C, 0x0F, 0xC6, 0xCB, 9]  # xmm9{k7}, xmm10, xmm11, 9
MEM = [0x62, 0xF1, 0x6C, 0x0A, 0xC6, 0x08, 1]  # xmm1{k2}, xmm2, [rax], 1
MEM16 = [0x62, 0xF1, 0x6C, 0x8A, 0xC6, 0x48, 0x01, 2]  # {z} [rax+16], 2
SIB = [0x62, 0xB1, 0x6C, 0x0B, 0xC6, 0x0C, 0x01, 4]  # {k3} [rcx+r8], 4
ALIAS1 = [0x62, 0xF1, 0x74, 0x0A, 0xC6, 0xCB, 0xE4]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF1, 0x6C, 0x0A, 0xC6, 0xC9, 0x1B]  # xmm1{k2}, xmm2, xmm1


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0x1B))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vshufps", ("x", 1), ("x", 3),
                                  0x1B | (2 << 8) | 2 << 12, 7, 16))
                row = dec(mod, base(0x1B, z=1))
                self.assertEqual(row.cc, 0x1B | (2 << 8) | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 9 | (10 << 8) | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False),
                                  1 | (2 << 8) | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False),
                                  2 | (2 << 8) | 2 << 12 | 1 << 15, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 4 | (2 << 8) | 3 << 12))
                # unmasked, z without mask, EVEX.b, L'L, V'=0,
                # pp 66/F3/F2, W=1, m-mmmm 00/0F38/0F3A,
                # opcode C7, dest/src2 above xmm15,
                # legacy prefix/REX
                for raw in ([0x62, 0xF1, 0x6C, 0x08, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0x6C, 0x88, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0x6C, 0x1A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0x6C, 0x2A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0x6C, 0x4A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0x6C, 0x6A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0x6C, 0x02, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0x6D, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0x6E, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0x6F, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0xEC, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xF0, 0x6C, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xF2, 0x6C, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xF3, 0x6C, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0x6C, 0x0A, 0xC7, 0xCB, 0],
                            [0x62, 0xE1, 0x6C, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xB1, 0x6C, 0x0A, 0xC6, 0xCB, 0],
                            [0x66, 0x62, 0xF1, 0x6C, 0x0A, 0xC6, 0xCB, 0],
                            [0x48, 0x62, 0xF1, 0x6C, 0x0A, 0xC6, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src1 lanes 11/22/33/44,
        # src2 lanes 55/66/77/88 (hex repeated)
        src1 = pack_bits([0x11111111, 0x22222222, 0x33333333, 0x44444444])
        src2 = pack_bits([0x55555555, 0x66666666, 0x77777777, 0x88888888])
        old = pack_bits([0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD])
        cases = [(0x1B, [0x44444444, 0x33333333, 0x66666666, 0x55555555]),
                 (0xE4, [0x11111111, 0x22222222, 0x77777777, 0x88888888]),
                 (0x00, [0x11111111, 0x11111111, 0x55555555, 0x55555555]),
                 (0xFF, [0x44444444, 0x44444444, 0x88888888, 0x88888888]),
                 (0x55, [0x22222222, 0x22222222, 0x66666666, 0x66666666]),
                 (0x4E, [0x33333333, 0x44444444, 0x55555555, 0x66666666])]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for imm, want in cases:
                    m = run(mod, base(imm), {1: old, 2: src1, 3: src2},
                            k={2: 0xF})
                    self.assertEqual(m.xmm[1], pack_bits(want), imm)
                # Per-lane merging / zeroing (native)
                m = run(mod, base(0x1B), {1: old, 2: src1, 3: src2},
                        k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x44444444, 0xBBBBBBBB, 0x66666666, 0xDDDDDDDD]))
                m = run(mod, base(0x1B, z=1), {1: old, 2: src1, 3: src2},
                        k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x44444444, 0, 0x66666666, 0]))
                m = run(mod, base(0x1B), {1: old, 2: src1, 3: src2},
                        k={2: 0})
                self.assertEqual(m.xmm[1], old)
                m = run(mod, base(0x1B, z=1), {1: old, 2: src1, 3: src2},
                        k={2: 0xF0})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(0x1B), {1: old, 2: src1, 3: src2},
                        k={2: 0xA})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xAAAAAAAA, 0x33333333, 0xCCCCCCCC, 0x55555555]))
                m = run(mod, HIGH, {9: old, 10: src1, 11: src2}, k={7: 0xF})
                self.assertEqual(m.xmm[9], pack_bits(
                    [0x22222222, 0x33333333, 0x55555555, 0x55555555]))
                m = run(mod, MEM, {1: old, 2: src1}, {0: 0x1000},
                        {0x1000: src2}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x22222222, 0x11111111, 0x55555555, 0x55555555]))
                m = run(mod, MEM16, {1: old, 2: src1}, {0: 0x1000},
                        {0x1000: old, 0x1010: src2}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x33333333, 0x11111111, 0x55555555, 0x55555555]))
                m = run(mod, SIB, {1: old, 2: src1}, {1: 0x1000, 8: 0x10},
                        {0x1010: src2}, k={3: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x11111111, 0x22222222, 0x55555555, 0x55555555]))
                # Destination aliasing either source (native)
                m = run(mod, ALIAS1, {1: src1, 3: src2}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x11111111, 0x22222222, 0x77777777, 0x44444444]))
                m = run(mod, ALIAS2, {1: src2, 2: src1}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x44444444, 0x66666666, 0x66666666, 0x88888888]))


if __name__ == "__main__":
    unittest.main()
