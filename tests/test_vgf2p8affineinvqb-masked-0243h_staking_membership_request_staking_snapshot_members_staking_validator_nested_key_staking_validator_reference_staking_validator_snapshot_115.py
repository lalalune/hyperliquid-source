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


# vgf2p8affineinvqb xmm1{k2}, xmm3, xmm4, 0x6b
def base(z=0, imm=0x6B):
    return [0x62, 0xF3, 0xE5, 0x8A if z else 0x0A, 0xCF, 0xCC, imm]


HIGH = [0x62, 0x53, 0xA5, 0x0F, 0xCF, 0xCC, 0x6B]  # xmm9{k7},xmm11,xmm12
HIGH_Z = [0x62, 0x53, 0xA5, 0x8F, 0xCF, 0xCC, 0x6B]
MEM = [0x62, 0xF3, 0xE5, 0x0A, 0xCF, 0x08, 0x6B]  # xmm1{k2},xmm3,[rax]
MEM16 = [0x62, 0xF3, 0xE5, 0x8A, 0xCF, 0x48, 0x01, 0x6B]  # {z} [rax+16]
SIB = [0x62, 0xB3, 0xE5, 0x0B, 0xCF, 0x0C, 0x01, 0x6B]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF3, 0xE5, 0x0A, 0xCF, 0xDC, 0x6B]  # xmm3{k2},xmm3,xmm4
ALIAS_Z = [0x62, 0xF3, 0xE5, 0x8A, 0xCF, 0xDC, 0x6B]
IMM = 0x6B << 4

SRC1 = int("090302abd86c361b8001ca53ff000257", 16)
SRC2 = int("0b0703010101010102ff020102998083", 16)
OLD = int("afaeadacabaaa9a8a7a6a5a4a3a2a1a0", 16)
FULL = int("906e976d69936e68b4c1763e696b03b4", 16)
FULL0 = int("fb05fc0602f80503dfaa1d55020068df", 16)
MERG5A = int("af6ead6d69aa6ea8a7c1a53e69a203a0", 16)
ZERO5A = int("006e006d69006e0000c1003e69000300", 16)
ALIAS_MERG = int("096e026d696c6e1b80c1ca3e69000357", 16)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vgf2p8affineinvqb", ("x", 1), ("x", 4), 2 << 12 | IMM | 3, 7, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15 | IMM | 3)
                row = dec(mod, base(imm=0))
                self.assertEqual(row.cc, 2 << 12 | 3)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 12), 7 << 12 | IMM | 11))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12 | IMM | 3))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 12 | 1 << 15 | IMM | 3, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 1, 8, 1, 0, False), 3 << 12 | IMM | 3, 8))
                # unmasked, z without mask, EVEX.b
                # (register #UD; memory qword
                # broadcast separate), L'L, V'=0
                # (src1 xmm19), W=0, pp combos,
                # U=0, m-mmmm 00/0F/0F38, opcode
                # CE (affineqb separate)/D0,
                # dest/src2 xmm17/19, reserved
                # P0 bit, legacy prefix or REX
                for raw in ([0x62, 0xF3, 0xE5, 0x08, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF3, 0xE5, 0x88, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF3, 0xE5, 0x1A, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF3, 0xE5, 0x1A, 0xCF, 0x08, 0x6B],
                            [0x62, 0xF3, 0xE5, 0x2A, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF3, 0xE5, 0x4A, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF3, 0xE5, 0x6A, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF3, 0xE5, 0x02, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF3, 0x65, 0x0A, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF3, 0xE6, 0x0A, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF3, 0xE7, 0x0A, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF3, 0xE4, 0x0A, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF3, 0xE1, 0x0A, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF0, 0xE5, 0x0A, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF1, 0xE5, 0x0A, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF2, 0xE5, 0x0A, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF3, 0xE5, 0x0A, 0xCE, 0xCC, 0x6B],
                            [0x62, 0xF3, 0xE5, 0x0A, 0xD0, 0xCC, 0x6B],
                            [0x62, 0xE3, 0xE5, 0x0A, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xB3, 0xE5, 0x0A, 0xCF, 0xCC, 0x6B],
                            [0x62, 0xF7, 0xE5, 0x0A, 0xCF, 0xCC, 0x6B],
                            [0x66, 0x62, 0xF3, 0xE5, 0x0A, 0xCF, 0xCC, 0x6B],
                            [0x48, 0x62, 0xF3, 0xE5, 0x0A, 0xCF, 0xCC, 0x6B]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: GF(2^8) inverse of
        # SRC1 bytes (0x00 lane stays 0x00),
        # then SRC2 matrix qwords affine XOR
        # imm8 0x6b (lane0 -> 0xb4), old
        # a0..af; imm8 0 gives FULL0.
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0xFFFF, FULL), (base(z=1), 0xFFFF, FULL),
                        (base(imm=0), 0xFFFF, FULL0),
                        (base(), 0, OLD), (base(z=1), 0, 0),
                        (base(), 0x5A5A, MERG5A),
                        (base(z=1), 0x5A5A, ZERO5A)):
                    m = run(mod, raw, {1: OLD, 3: SRC1, 4: SRC2}, k={2: mask})
                    self.assertEqual(m.xmm[1], want)
                m = run(mod, HIGH, {9: OLD, 11: SRC1, 12: SRC2}, k={7: 0x5A5A})
                self.assertEqual(m.xmm[9], MERG5A)
                m = run(mod, HIGH_Z, {9: OLD, 11: SRC1, 12: SRC2}, k={7: 0x5A5A})
                self.assertEqual(m.xmm[9], ZERO5A)
                m = run(mod, MEM, {1: OLD, 3: SRC1}, regs={0: 0x1000},
                        mem={0x1000: SRC2}, k={2: 0x5A5A})
                self.assertEqual(m.xmm[1], MERG5A)
                m = run(mod, ALIAS, {3: SRC1, 4: SRC2}, k={2: 0x5A5A})
                self.assertEqual(m.xmm[3], ALIAS_MERG)
                m = run(mod, ALIAS_Z, {3: SRC1, 4: SRC2}, k={2: 0x5A5A})
                self.assertEqual(m.xmm[3], ZERO5A)


if __name__ == "__main__":
    unittest.main()
