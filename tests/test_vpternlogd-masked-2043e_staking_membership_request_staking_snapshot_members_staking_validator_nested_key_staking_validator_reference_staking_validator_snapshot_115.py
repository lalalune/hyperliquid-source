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


# vpternlogd xmm1{k2}, xmm2, xmm3, imm8 (merging / zeroing)
def base(z=0, imm=0x96):
    return [0x62, 0xF3, 0x6D, 0x8A if z else 0x0A, 0x25, 0xCB, imm]


HIGH = [0x62, 0x53, 0x2D, 0x0F, 0x25, 0xCB, 0x80]  # xmm9{k7}, xmm10, xmm11, 0x80
MEM = [0x62, 0xF3, 0x6D, 0x0A, 0x25, 0x08, 0x96]  # xmm1{k2}, xmm2, [rax], 0x96
MEM_Z = [0x62, 0xF3, 0x6D, 0x8A, 0x25, 0x08, 0x96]
MEM16 = [0x62, 0xF3, 0x6D, 0x0A, 0x25, 0x48, 0x01, 0x96]  # [rax+16]
MEMNEG = [0x62, 0xF3, 0x6D, 0x0A, 0x25, 0x48, 0xFF, 0x96]  # [rax-16]
SIB = [0x62, 0xB3, 0x6D, 0x0B, 0x25, 0x0C, 0x01, 0x96]  # [rcx+r8]{k3}
ALIAS = [0x62, 0xF3, 0x75, 0x0A, 0x25, 0xC9, 0x96]  # xmm1{k2}, xmm1, xmm1, 0x96


def pack_dwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFFFFFF) << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpternlogd", ("x", 1), ("x", 3),
                                  0x96 | 2 << 8 | 2 << 12, 7, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 0x96 | 2 << 8 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 0x80 | 10 << 8 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False),
                                  0x96 | 2 << 8 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, None, 1, 16, False), 8))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 0x96 | 2 << 8 | 3 << 12))
                # unmasked, z without mask, EVEX.b
                # register/memory-broadcast, L'L,
                # src1 above xmm15 (V'=0), pp
                # none/F3/F2, W=1, fixed-bit clear,
                # m-mmmm 00/0F/0F38, opcode 24/26,
                # dest17/src2-19, reserved P0 bit,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF3, 0x6D, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x88, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x1A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x1A, 0x25, 0x08, 0x96],
                            [0x62, 0xF3, 0x6D, 0x2A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x4A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x6A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x02, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6C, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6E, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6F, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0xED, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x69, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x24, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x26, 0xCB, 0x96],
                            [0x62, 0xE3, 0x6D, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xB3, 0x6D, 0x0A, 0x25, 0xCB, 0x96],
                            [0x62, 0xF7, 0x6D, 0x0A, 0x25, 0xCB, 0x96],
                            [0x66, 0x62, 0xF3, 0x6D, 0x0A, 0x25, 0xCB, 0x96],
                            [0x48, 0x62, 0xF3, 0x6D, 0x0A, 0x25, 0xCB, 0x96]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: A = old dest, B = src1
        # (EVEX.vvvv), C = src2 (r/m); result bit
        # is imm8[(A<<2)|(B<<1)|C] per bit.
        a = [0xFF00FF00, 0x12345678, 0xAAAAAAAA, 0x00000000]
        b = [0x0F0F0F0F, 0x9ABCDEF0, 0xCCCCCCCC, 0xFFFFFFFF]
        c = [0x33333333, 0x0F1E2D3C, 0xF0F0F0F0, 0x55555555]
        full96 = [0xC33CC33C, 0x8796A5B4, 0x96969696, 0xAAAAAAAA]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0xF, full96),
                        (base(z=1), 0xF, full96),
                        (base(), 0, a),
                        (base(z=1), 0, [0, 0, 0, 0]),
                        (base(), 0x5, [full96[0], a[1], full96[2], a[3]]),
                        (base(z=1), 0x5, [full96[0], 0, full96[2], 0]),
                        (base(), 0xA, [a[0], full96[1], a[2], full96[3]]),
                        (base(z=1), 0xA, [0, full96[1], 0, full96[3]]),
                        # mask bits above lane 3 ignored
                        (base(), 0x10, a),
                        (base(z=1), 0x10, [0, 0, 0, 0]),
                        (base(), 0xFFFF, full96)):
                    m = run(mod, raw, {1: pack_dwords(a), 2: pack_dwords(b),
                                       3: pack_dwords(c)}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_dwords(want), (raw, mask))
                # imm8 truth table (native): 0xF0 = A,
                # 0xCC = B, 0xAA = C, 0x80 = A&B&C,
                # 0x01 = ~(A|B|C), 0xE8 majority,
                # 0x69 = ~(A^B^C), 0x00/0xFF constant
                for imm, want in (
                        (0xF0, a), (0xCC, b), (0xAA, c),
                        (0x80, [0x03000300, 0x02140430, 0x80808080, 0]),
                        (0x01, [0x00C000C0, 0x60410003, 0x01010101, 0]),
                        (0xE8, [0x3F033F03, 0x1A3C5E78, 0xE8E8E8E8, 0x55555555]),
                        (0x69, [0x3CC33CC3, 0x78695A4B, 0x69696969, 0x55555555]),
                        (0x00, [0, 0, 0, 0]),
                        (0xFF, [0xFFFFFFFF] * 4)):
                    m = run(mod, base(imm=imm),
                            {1: pack_dwords(a), 2: pack_dwords(b),
                             3: pack_dwords(c)}, k={2: 0xF})
                    self.assertEqual(m.xmm[1], pack_dwords(want), imm)
                m = run(mod, HIGH, {9: pack_dwords(a), 10: pack_dwords(b),
                                    11: pack_dwords(c)}, k={7: 0x5})
                self.assertEqual(m.xmm[9], pack_dwords(
                    [0x03000300, a[1], 0x80808080, a[3]]))
                # memory third input, merging and
                # zeroing (zeroing is register-dest
                # here, so it is native-valid)
                m = run(mod, MEM, {1: pack_dwords(a), 2: pack_dwords(b)},
                        {0: 0x1000}, {0x1000: pack_dwords(c)}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_dwords(
                    [full96[0], a[1], full96[2], a[3]]))
                m = run(mod, MEM_Z, {1: pack_dwords(a), 2: pack_dwords(b)},
                        {0: 0x1000}, {0x1000: pack_dwords(c)}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_dwords(
                    [full96[0], 0, full96[2], 0]))
                m = run(mod, MEM16, {1: pack_dwords(a), 2: pack_dwords(b)},
                        {0: 0x1000}, {0x1010: pack_dwords(c)}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_dwords(full96))
                m = run(mod, SIB, {1: pack_dwords(a), 2: pack_dwords(b)},
                        {1: 0x1000, 8: 0x10}, {0x1010: pack_dwords(c)},
                        k={3: 0xA})
                self.assertEqual(m.xmm[1], pack_dwords(
                    [a[0], full96[1], a[2], full96[3]]))
                # alias dest = both sources (native):
                # imm 0x96 of three identical inputs
                # is the input itself
                m = run(mod, ALIAS, {1: pack_dwords(a)}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_dwords(a))


if __name__ == "__main__":
    unittest.main()
