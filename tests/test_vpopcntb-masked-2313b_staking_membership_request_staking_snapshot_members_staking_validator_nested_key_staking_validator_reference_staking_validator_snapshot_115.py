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


# vpopcntb xmm1{k2}, xmm2 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x7D, 0x8A if z else 0x0A, 0x54, 0xCA]


HIGH = [0x62, 0x52, 0x7D, 0x0F, 0x54, 0xCB]  # xmm9{k7}, xmm11
HIGH_Z = [0x62, 0x52, 0x7D, 0x8F, 0x54, 0xCB]
MEM = [0x62, 0xF2, 0x7D, 0x0A, 0x54, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF2, 0x7D, 0x8A, 0x54, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB2, 0x7D, 0x0B, 0x54, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF2, 0x7D, 0x0A, 0x54, 0xC9]  # xmm1{k2}, xmm1
ALIAS_Z = [0x62, 0xF2, 0x7D, 0x8A, 0x54, 0xC9]

SRC_B = [0x00, 0x01, 0x03, 0x07, 0x0F, 0x1F, 0x3F, 0x7F,
         0xFF, 0x80, 0x55, 0xAA, 0xF0, 0x96, 0x69, 0xC3]
POP_B = [0, 1, 2, 3, 4, 5, 6, 7, 8, 1, 4, 4, 4, 4, 4, 4]
OLD_B = [0xA0 + i for i in range(16)]


def pack_bytes(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (8 * lane)
    return result


def expected(mask, z, pop=POP_B, old=OLD_B):
    return pack_bytes([
        pop[lane] if (mask >> lane) & 1 else (0 if z else old[lane])
        for lane in range(16)])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpopcntb", ("x", 1), ("x", 2), 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                # unmasked, z without mask, EVEX.b (register
                # and memory), L'L, V'=0, EVEX.vvvv other
                # than 1111, vpopcntw (W=1), vpopcntd
                # (opcode 55), vpopcntq (55 W=1), pp other
                # than 66, U=0, m-mmmm 00/0F/0F3A,
                # dest/src xmm17/19, reserved P0 bit,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x88, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x54, 0x08],
                            [0x62, 0xF2, 0x7D, 0x2A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x4A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x6A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x02, 0x54, 0xCA],
                            [0x62, 0xF2, 0x75, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x05, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x55, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x55, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x79, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x54, 0xCA],
                            [0x62, 0xE2, 0x7D, 0x0A, 0x54, 0xCA],
                            [0x62, 0xB2, 0x7D, 0x0A, 0x54, 0xCB],
                            [0x62, 0xF6, 0x7D, 0x0A, 0x54, 0xCA],
                            [0x66, 0x62, 0xF2, 0x7D, 0x0A, 0x54, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7D, 0x0A, 0x54, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src bytes SRC_B with byte
        # popcounts POP_B, old dest bytes 0xA0..0xAF.
        src = pack_bytes(SRC_B)
        old = pack_bytes(OLD_B)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 0x8000, 0x00FF, 0xFF00,
                             0x5555, 0xAAAA, 0xFFFF, 0x1234):
                    for z in (0, 1):
                        m = run(mod, base(z=z), {1: old, 2: src},
                                k={2: mask})
                        self.assertEqual(m.xmm[1], expected(mask, z),
                                         (mask, z))
                # explicit native spot checks
                m = run(mod, base(), {1: old, 2: src}, k={2: 0xFFFF})
                self.assertEqual(m.xmm[1], 0x0404040404040108
                                 << 64 | 0x0706050403020100)
                m = run(mod, base(z=1), {1: old, 2: src}, k={2: 0x5555})
                self.assertEqual(m.xmm[1], 0x0004000400040008
                                 << 64 | 0x0006000400020000)
                m = run(mod, HIGH, {9: old, 11: src}, k={7: 0xFF00})
                self.assertEqual(m.xmm[9], expected(0xFF00, 0))
                m = run(mod, HIGH_Z, {9: old, 11: src}, k={7: 0xFF00})
                self.assertEqual(m.xmm[9], expected(0xFF00, 1))
                # mem128 source (native [rax]=src, mask 00ff)
                m = run(mod, MEM, {1: old}, regs={0: 0x1000},
                        mem={0x1000: src}, k={2: 0x00FF})
                self.assertEqual(m.xmm[1], expected(0x00FF, 0))
                # alias dest = source (native): popcounts
                # of old bytes 0xA0..0xAF
                alias_pop = [2, 3, 3, 4, 3, 4, 4, 5,
                             3, 4, 4, 5, 4, 5, 5, 6]
                m = run(mod, ALIAS, {1: old}, k={2: 0x5555})
                self.assertEqual(m.xmm[1], expected(
                    0x5555, 0, pop=alias_pop))
                m = run(mod, ALIAS_Z, {1: old}, k={2: 0xAAAA})
                self.assertEqual(m.xmm[1], expected(
                    0xAAAA, 1, pop=alias_pop))
                m = run(mod, ALIAS, {1: old}, k={2: 0})
                self.assertEqual(m.xmm[1], old)
                m = run(mod, ALIAS_Z, {1: old}, k={2: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
