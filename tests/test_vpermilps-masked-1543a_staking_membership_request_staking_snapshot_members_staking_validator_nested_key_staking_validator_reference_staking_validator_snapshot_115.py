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


# vpermilps xmm1{k2}, xmm3, imm8 (merging / zeroing)
def base(imm=0x1B, z=0):
    return [0x62, 0xF3, 0x7D, 0x8A if z else 0x0A, 0x04, 0xCB, imm]


HIGH = [0x62, 0x53, 0x7D, 0x0F, 0x04, 0xCB, 0xE4]  # xmm9{k7}, xmm11
MEM = [0x62, 0xF3, 0x7D, 0x0A, 0x04, 0x08, 0x1B]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF3, 0x7D, 0x8A, 0x04, 0x48, 0x01, 0x1B]  # {z} [rax+16]
SIB = [0x62, 0xB3, 0x7D, 0x0B, 0x04, 0x0C, 0x01, 0x1B]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF3, 0x7D, 0x0A, 0x04, 0xC9, 0x1B]  # xmm1{k2}, xmm1
OLD = sum(v << (32 * i) for i, v in enumerate(
    [0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD]))
SRC = sum(v << (32 * i) for i, v in enumerate(
    [0x11111111, 0x22222222, 0x33333333, 0x44444444]))


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpermilps", ("x", 1), ("x", 3),
                                  0x1B | 2 << 8, 7, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 0x1B | 2 << 8 | 1 << 11)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 0xE4 | 7 << 8))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False),
                                  0x1B | 2 << 8))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False),
                                  0x1B | 2 << 8 | 1 << 11, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 0x1B | 3 << 8))
                # unmasked, z without mask, EVEX.b, L'L
                # 01/10/11, V'=0, pp none/F3/F2, W=1,
                # vvvv != 1111, m-mmmm 00/0F/0F38, opcode
                # 05, dest/src xmm17, legacy prefix/REX
                for raw in ([0x62, 0xF3, 0x7D, 0x08, 0x04, 0xCB, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x88, 0x04, 0xCB, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x1A, 0x04, 0xCB, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x2A, 0x04, 0xCB, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x4A, 0x04, 0xCB, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x6A, 0x04, 0xCB, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x02, 0x04, 0xCB, 0x1B],
                            [0x62, 0xF3, 0x7C, 0x0A, 0x04, 0xCB, 0x1B],
                            [0x62, 0xF3, 0x7E, 0x0A, 0x04, 0xCB, 0x1B],
                            [0x62, 0xF3, 0x7F, 0x0A, 0x04, 0xCB, 0x1B],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x04, 0xCB, 0x1B],
                            [0x62, 0xF3, 0x75, 0x0A, 0x04, 0xCB, 0x1B],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x04, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x04, 0xCB, 0x1B],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x04, 0xCB, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x05, 0xCB, 0x1B],
                            [0x62, 0xE3, 0x7D, 0x0A, 0x04, 0xCB, 0x1B],
                            [0x62, 0xB3, 0x7D, 0x0A, 0x04, 0xC9, 0x1B],
                            [0x66, 0x62, 0xF3, 0x7D, 0x0A, 0x04, 0xCB, 0x1B],
                            [0x48, 0x62, 0xF3, 0x7D, 0x0A, 0x04, 0xCB, 0x1B]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors, imm8 lane select per lane
        cases = [
            (0x1B, [0x44444444, 0x33333333, 0x22222222, 0x11111111]),
            (0xE4, [0x11111111, 0x22222222, 0x33333333, 0x44444444]),
            (0x00, [0x11111111] * 4),
            (0xFF, [0x44444444] * 4),
            (0x93, [0x44444444, 0x11111111, 0x22222222, 0x33333333]),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for imm, want in cases:
                    m = run(mod, base(imm), {3: SRC, 1: OLD}, k={2: 0xF})
                    self.assertEqual(m.xmm[1], pack_bits(want), imm)
                # per-lane merging / zeroing, mask bits
                # above lane 3 ignored
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x44444444, 0xBBBBBBBB, 0x22222222, 0xDDDDDDDD]))
                m = run(mod, base(z=1), {3: SRC, 1: OLD}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x44444444, 0, 0x22222222, 0]))
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, base(z=1), {3: SRC, 1: OLD}, k={2: 0})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(z=1), {3: SRC, 1: OLD}, k={2: 0xF0})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0xA})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xAAAAAAAA, 0x33333333, 0xCCCCCCCC, 0x11111111]))
                m = run(mod, base(z=1), {3: SRC, 1: OLD}, k={2: 0xA})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0x33333333, 0, 0x11111111]))
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_bits(cases[0][1]))
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0xF5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x44444444, 0xBBBBBBBB, 0x22222222, 0xDDDDDDDD]))
                # dword copy: SNaN bits preserved, no quieting
                special = pack_bits(
                    [0x7F800001, 0xFF800001, 0x7FC00001, 0x00000001])
                m = run(mod, base(), {3: special, 1: OLD}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x00000001, 0x7FC00001, 0xFF800001, 0x7F800001]))
                m = run(mod, base(), {3: special, 1: OLD}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x00000001, 0xBBBBBBBB, 0xFF800001, 0xDDDDDDDD]))
                m = run(mod, HIGH, {11: SRC, 9: OLD}, k={7: 0xF})
                self.assertEqual(m.xmm[9], SRC)
                m = run(mod, MEM, {1: OLD}, {0: 0x1000},
                        {0x1000: SRC}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(cases[0][1]))
                m = run(mod, MEM16, {1: OLD}, {0: 0x1000},
                        {0x1000: OLD, 0x1010: SRC}, k={2: 0xA})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0x33333333, 0, 0x11111111]))
                m = run(mod, SIB, {1: OLD}, {1: 0x1000, 8: 0},
                        {0x1000: SRC}, k={3: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(cases[0][1]))
                m = run(mod, ALIAS, {1: SRC}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x44444444, 0x22222222, 0x22222222, 0x44444444]))
                m = run(mod, [0x62, 0xF3, 0x7D, 0x8A, 0x04, 0xC9, 0x1B],
                        {1: SRC}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x44444444, 0, 0x22222222, 0]))


if __name__ == "__main__":
    unittest.main()
