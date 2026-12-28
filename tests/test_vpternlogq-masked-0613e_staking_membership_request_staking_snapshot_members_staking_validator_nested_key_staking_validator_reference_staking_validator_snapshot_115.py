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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0xFFFF] * 8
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


# vpternlogq xmm1{k2}, xmm2, xmm3, imm8
# (xmm1 dest and src1, xmm2 src2, xmm3 src3)
def base(z=0, imm=0x96):
    return [0x62, 0xF3, 0xED, 0x8A if z else 0x0A, 0x25, 0xCB, imm]


HIGH = [0x62, 0x53, 0xAD, 0x0F, 0x25, 0xCB, 0x96]  # xmm9{k7},xmm10,xmm11
HIGH_Z = [0x62, 0x53, 0xAD, 0x8F, 0x25, 0xCB, 0x96]
MEM = [0x62, 0xF3, 0xED, 0x0A, 0x25, 0x08, 0x96]  # xmm1{k2},xmm2,[rax]
MEM16 = [0x62, 0xF3, 0xED, 0x8A, 0x25, 0x48, 0x01, 0x96]  # {z} [rax+16]
MEMNEG = [0x62, 0xF3, 0xED, 0x0A, 0x25, 0x48, 0xFF, 0x96]  # [rax-16]
SIB = [0x62, 0xB3, 0xED, 0x0B, 0x25, 0x0C, 0x01, 0x96]  # {k3} [rcx+r8]
ALIAS2 = [0x62, 0xF3, 0xED, 0x0A, 0x25, 0xD3, 0x96]  # xmm2{k2},xmm2,xmm3
ALIAS3 = [0x62, 0xF3, 0xED, 0x0A, 0x25, 0xDB, 0x96]  # xmm3{k2},xmm2,xmm3
IMM = 0x96 << 4

A = int("0ff00ff00ff00ff0f0f0f0f0f0f0f0f0", 16)
B = int("3333333333333333cccccccccccccccc", 16)
C = int("5555555555555555aaaaaaaaaaaaaaaa", 16)
FULL = int("69966996699669969696969696969696", 16)
IMMS = {0x00: 0,
        0xFF: int("ffffffffffffffffffffffffffffffff", 16),
        0xE8: int("1771177117711771e8e8e8e8e8e8e8e8", 16),
        0xCA: int("5335533553355335cacacacacacacaca", 16),
        0xFE: int("7ff77ff77ff77ff7fefefefefefefefe", 16),
        0x80: int("01100110011001108080808080808080", 16),
        0x01: int("80088008800880080101010101010101", 16),
        0x10: int("08800880088008801010101010101010", 16),
        0x02: int("40044004400440040202020202020202", 16),
        0x6B: int("d66dd66dd66dd66d6b6b6b6b6b6b6b6b", 16)}
MERG1 = int("0ff00ff00ff00ff09696969696969696", 16)
ZERO1 = int("00000000000000009696969696969696", 16)
MERG2 = int("6996699669966996f0f0f0f0f0f0f0f0", 16)
ZERO2 = int("69966996699669960000000000000000", 16)
DISP16 = int("1ee11ee11ee11ee11e1e1e1e1e1e1e1e", 16)
DISPNEG = int("2dd22dd22dd22dd22d2d2d2d2d2d2d2d", 16)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpternlogq", ("x", 1), ("x", 3), 2 << 12 | IMM | 2, 7, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15 | IMM | 2)
                row = dec(mod, base(imm=0))
                self.assertEqual(row.cc, 2 << 12 | 2)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7 << 12 | IMM | 10))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12 | IMM | 2))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 12 | 1 << 15 | IMM | 2, 8))
                row = dec(mod, MEMNEG)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, None, 1, -16, False), 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 1, 8, 1, 0, False), 3 << 12 | IMM | 2, 8))
                # unmasked, z without mask, EVEX.b
                # (register #UD; memory qword
                # broadcast separate), L'L, V'=0
                # (src2 xmm18), W=0 vpternlogd
                # separate, pp combos, U=0,
                # m-mmmm 00/0F/0F38, opcode
                # 24/26, dest/src3 xmm17/19,
                # reserved P0 bit, legacy/REX
                for raw in ([0x62, 0xF3, 0xED, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0xED, 0x88, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0xED, 0x1A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0xED, 0x1A, 0x25, 0x08, 0x96],
                            [0x62, 0xF3, 0xED, 0x2A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0xED, 0x4A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0xED, 0x6A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0xED, 0x02, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0xEC, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0xEE, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0xEF, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0xE9, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF0, 0xED, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF1, 0xED, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF2, 0xED, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0xED, 0x0A, 0x24, 0xCB, 0x96],
                            [0x62, 0xF3, 0xED, 0x0A, 0x26, 0xCB, 0x96],
                            [0x62, 0xE3, 0xED, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xB3, 0xED, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF7, 0xED, 0x0A, 0x25, 0xCB, 0x96],
                            [0x66, 0x62, 0xF3, 0xED, 0x0A, 0x25, 0xCB, 0x96],
                            [0x48, 0x62, 0xF3, 0xED, 0x0A, 0x25, 0xCB, 0x96]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: dest/src1 A, src2 B,
        # src3 C, imm8 0x96 gives FULL; other
        # imm8 values in IMMS.
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 3, FULL), (base(z=1), 3, FULL),
                        (base(), 0, A), (base(z=1), 0, 0),
                        (base(), 1, MERG1), (base(z=1), 1, ZERO1),
                        (base(), 2, MERG2), (base(z=1), 2, ZERO2),
                        (base(), 4, A), (base(z=1), 4, 0),
                        (base(), 5, MERG1),
                        (base(), 0xFFFFFFFF, FULL)):
                    m = run(mod, raw, {1: A, 2: B, 3: C}, k={2: mask})
                    self.assertEqual(m.xmm[1], want)
                for imm, want in IMMS.items():
                    m = run(mod, base(imm=imm), {1: A, 2: B, 3: C}, k={2: 3})
                    self.assertEqual(m.xmm[1], want)
                m = run(mod, HIGH, {9: A, 10: B, 11: C}, k={7: 1})
                self.assertEqual(m.xmm[9], MERG1)
                m = run(mod, HIGH_Z, {9: A, 10: B, 11: C}, k={7: 2})
                self.assertEqual(m.xmm[9], ZERO2)
                m = run(mod, MEM, {1: A, 2: B}, regs={0: 0x1000},
                        mem={0x1000: C}, k={2: 3})
                self.assertEqual(m.xmm[1], FULL)
                m = run(mod, MEM16, {1: A, 2: B}, regs={0: 0x1000},
                        mem={0x1010: int("22" * 16, 16)}, k={2: 3})
                self.assertEqual(m.xmm[1], DISP16)
                m = run(mod, MEMNEG, {1: A, 2: B}, regs={0: 0x1010},
                        mem={0x1000: int("11" * 16, 16)}, k={2: 3})
                self.assertEqual(m.xmm[1], DISPNEG)
                m = run(mod, SIB, {1: A, 2: B}, regs={1: 0x1000, 8: 16},
                        mem={0x1010: int("22" * 16, 16)}, k={3: 3})
                self.assertEqual(m.xmm[1], DISP16)
                m = run(mod, ALIAS2, {2: A, 3: C}, k={2: 3})
                self.assertEqual(m.xmm[2], C)
                m = run(mod, ALIAS2, {2: A, 3: C}, k={2: 1})
                self.assertEqual(m.xmm[2],
                                 int("0ff00ff00ff00ff0aaaaaaaaaaaaaaaa", 16))
                m = run(mod, ALIAS3, {3: A, 2: B}, k={2: 3})
                self.assertEqual(m.xmm[3], B)
                m = run(mod, ALIAS3, {3: A, 2: B}, k={2: 2})
                self.assertEqual(m.xmm[3],
                                 int("3333333333333333f0f0f0f0f0f0f0f0", 16))


if __name__ == "__main__":
    unittest.main()
