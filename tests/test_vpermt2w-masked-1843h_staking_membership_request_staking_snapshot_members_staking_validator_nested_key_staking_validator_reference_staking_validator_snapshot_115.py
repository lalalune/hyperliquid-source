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


# vpermt2w xmm1{k2}, xmm2, xmm3 (merging / zeroing):
# old xmm1 = first table, xmm2 = index, xmm3 = second table
def base(z=0):
    return [0x62, 0xF2, 0xED, 0x8A if z else 0x0A, 0x7D, 0xCB]


HIGH = [0x62, 0x52, 0xAD, 0x0F, 0x7D, 0xCB]  # xmm9{k7}, xmm10, xmm11
MEM = [0x62, 0xF2, 0xED, 0x0A, 0x7D, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0xED, 0x8A, 0x7D, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB2, 0xED, 0x0B, 0x7D, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS1 = [0x62, 0xF2, 0xED, 0x0A, 0x7D, 0xD3]  # xmm2{k2}, xmm2, xmm3
ALIAS1_Z = [0x62, 0xF2, 0xED, 0x8A, 0x7D, 0xD3]
ALIAS2 = [0x62, 0xF2, 0xED, 0x0A, 0x7D, 0xDB]  # xmm3{k2}, xmm2, xmm3
ALIAS2_Z = [0x62, 0xF2, 0xED, 0x8A, 0x7D, 0xDB]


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
                                 ("vpermt2w", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 | 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                # unmasked, z without mask, EVEX.b, L'L, V'=0,
                # pp none/F3/F2, W=0 (vpermt2b), m-mmmm
                # 00/0F/0F3A, opcode 7C/7E, dest/table2
                # xmm17/19, legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0xED, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x2A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x4A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x6A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x02, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x7C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x7E, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0A, 0x7D, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x0A, 0x7D, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x0A, 0x7D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest (first table)
        # words 0xa000..0xa007, index words with
        # junk bits 15:4 (only low 4 bits select:
        # bit 3 table, bits 2:0 word), second
        # table 0xb000..0xb007. Mask set permutes,
        # clear keeps old dest merging or zeroes
        # zeroing.
        idx = pack_words([0xf, 0xfff0, 0x123e, 0xabc1, 0x555d, 0xaaa2, 0x800c, 0x7f3])
        t1 = pack_words([0xa000, 0xa001, 0xa002, 0xa003, 0xa004, 0xa005, 0xa006, 0xa007])
        t2 = pack_words([0xb000, 0xb001, 0xb002, 0xb003, 0xb004, 0xb005, 0xb006, 0xb007])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0x0, [0xa000, 0xa001, 0xa002, 0xa003, 0xa004, 0xa005, 0xa006, 0xa007]),
                        (base(z=1), 0x0, [0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0]),
                        (base(), 0xff, [0xb007, 0xa000, 0xb006, 0xa001, 0xb005, 0xa002, 0xb004, 0xa003]),
                        (base(z=1), 0xff, [0xb007, 0xa000, 0xb006, 0xa001, 0xb005, 0xa002, 0xb004, 0xa003]),
                        (base(), 0x55, [0xb007, 0xa001, 0xb006, 0xa003, 0xb005, 0xa005, 0xb004, 0xa007]),
                        (base(z=1), 0x55, [0xb007, 0x0, 0xb006, 0x0, 0xb005, 0x0, 0xb004, 0x0]),
                        (base(), 0xaa, [0xa000, 0xa000, 0xa002, 0xa001, 0xa004, 0xa002, 0xa006, 0xa003]),
                        (base(z=1), 0xaa, [0x0, 0xa000, 0x0, 0xa001, 0x0, 0xa002, 0x0, 0xa003]),
                        (base(), 0xf, [0xb007, 0xa000, 0xb006, 0xa001, 0xa004, 0xa005, 0xa006, 0xa007]),
                        (base(z=1), 0xf, [0xb007, 0xa000, 0xb006, 0xa001, 0x0, 0x0, 0x0, 0x0]),
                        (base(), 0xf0, [0xa000, 0xa001, 0xa002, 0xa003, 0xb005, 0xa002, 0xb004, 0xa003]),
                        (base(z=1), 0xf0, [0x0, 0x0, 0x0, 0x0, 0xb005, 0xa002, 0xb004, 0xa003]),
                        (base(), 0x81, [0xb007, 0xa001, 0xa002, 0xa003, 0xa004, 0xa005, 0xa006, 0xa003]),
                        (base(z=1), 0x81, [0xb007, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0xa003]),
                        (base(), 0x3c, [0xa000, 0xa001, 0xb006, 0xa001, 0xb005, 0xa002, 0xa006, 0xa007]),
                        (base(z=1), 0x3c, [0x0, 0x0, 0xb006, 0xa001, 0xb005, 0xa002, 0x0, 0x0]),
                        ):
                    m = run(mod, raw, {1: t1, 2: idx, 3: t2}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_words(want), (raw, mask))
                m = run(mod, HIGH, {9: t1, 10: idx, 11: t2}, k={7: 0x55})
                self.assertEqual(m.xmm[9], pack_words([0xb007, 0xa001, 0xb006, 0xa003, 0xb005, 0xa005, 0xb004, 0xa007]))
                m = run(mod, MEM, {1: t1, 2: idx}, {0: 0x1000},
                        {0x1000: t2}, k={2: 0x55})
                self.assertEqual(m.xmm[1], pack_words([0xb007, 0xa001, 0xb006, 0xa003, 0xb005, 0xa005, 0xb004, 0xa007]))
                m = run(mod, MEM16, {1: t1, 2: idx}, {0: 0x1000},
                        {0x1000: 0, 0x1010: t2}, k={2: 0x55})
                self.assertEqual(m.xmm[1], pack_words([0xb007, 0x0, 0xb006, 0x0, 0xb005, 0x0, 0xb004, 0x0]))
                # alias dest = index source: old dest
                # (first table) is the index words;
                # clear lanes keep them merging
                m = run(mod, ALIAS1, {2: idx, 3: t2}, k={2: 0x55})
                self.assertEqual(m.xmm[2], pack_words([0xb007, 0xfff0, 0xb006, 0xabc1, 0xb005, 0xaaa2, 0xb004, 0x7f3]))
                m = run(mod, ALIAS1, {2: idx, 3: t2}, k={2: 0})
                self.assertEqual(m.xmm[2], idx)
                m = run(mod, ALIAS1, {2: idx, 3: t2}, k={2: 0xFF})
                self.assertEqual(m.xmm[2], pack_words([0xb007, 0xf, 0xb006, 0xfff0, 0xb005, 0x123e, 0xb004, 0xabc1]))
                m = run(mod, ALIAS1_Z, {2: idx, 3: t2}, k={2: 0x55})
                self.assertEqual(m.xmm[2], pack_words([0xb007, 0x0, 0xb006, 0x0, 0xb005, 0x0, 0xb004, 0x0]))
                # alias dest = second table: both
                # tables are the old dest words;
                # clear lanes keep them merging
                m = run(mod, ALIAS2, {2: idx, 3: t1}, k={2: 0x55})
                self.assertEqual(m.xmm[3], pack_words([0xa007, 0xa001, 0xa006, 0xa003, 0xa005, 0xa005, 0xa004, 0xa007]))
                m = run(mod, ALIAS2, {2: idx, 3: t1}, k={2: 0xFF})
                self.assertEqual(m.xmm[3], pack_words([0xa007, 0xa000, 0xa006, 0xa001, 0xa005, 0xa002, 0xa004, 0xa003]))
                m = run(mod, ALIAS2_Z, {2: idx, 3: t1}, k={2: 0x55})
                self.assertEqual(m.xmm[3], pack_words([0xa007, 0x0, 0xa006, 0x0, 0xa005, 0x0, 0xa004, 0x0]))


if __name__ == "__main__":
    unittest.main()
