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

# vpmovsxbw xmm1{k2}, xmm2 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x7D, 0x8A if z else 0x0A, 0x20, 0xCA]


HIGH = [0x62, 0x52, 0x7D, 0x0F, 0x20, 0xCA]  # xmm9{k7}, xmm10
MEM = [0x62, 0xF2, 0x7D, 0x0A, 0x20, 0x08]  # xmm1{k2}, [rax]
MEM_Z = [0x62, 0xF2, 0x7D, 0x8A, 0x20, 0x08]
MEM8 = [0x62, 0xF2, 0x7D, 0x0A, 0x20, 0x48, 0x01]  # [rax+8]
MEMNEG = [0x62, 0xF2, 0x7D, 0x0A, 0x20, 0x48, 0xFF]  # [rax-8]
SIB = [0x62, 0xB2, 0x7D, 0x0B, 0x20, 0x0C, 0x01]  # xmm1{k3}, [rcx+r8]
ALIAS = [0x62, 0xF2, 0x7D, 0x0A, 0x20, 0xD2]  # xmm2{k2}, xmm2
ALIAS_Z = [0x62, 0xF2, 0x7D, 0x8A, 0x20, 0xD2]


def pack_words(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFF) << (16 * lane)
    return result


def pack_bytes(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (8 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpmovsxbw", ("x", 1), ("x", 2), 2 << 12, 6, 8))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 10), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12))
                row = dec(mod, MEM_Z)
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, MEM8)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, None, 1, 8, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -8, False))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                # unmasked, z without mask, EVEX.b
                # register/memory, L'L, V'=0, vvvv, W=1,
                # pp none/F3/F2, m-mmmm 00/0F/0F3A,
                # opcode 30/21/31/22, dest/src xmm17/18,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x20, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x88, 0x20, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x20, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x20, 0x08],
                            [0x62, 0xF2, 0x7D, 0x2A, 0x20, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x4A, 0x20, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x6A, 0x20, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x02, 0x20, 0xCA],
                            [0x62, 0xF2, 0x75, 0x0A, 0x20, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x20, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x20, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x20, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x20, 0xCA],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x20, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x20, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x20, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x30, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x21, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x31, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x22, 0xCA],
                            [0x62, 0xE2, 0x7D, 0x0A, 0x20, 0xCA],
                            [0x62, 0xB2, 0x7D, 0x0A, 0x20, 0xCA],
                            [0x66, 0x62, 0xF2, 0x7D, 0x0A, 0x20, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7D, 0x0A, 0x20, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: source bytes
        # 7f/80/00/ff/01/fe/40/c0 sign-extend to
        # words 007f/ff80/0000/ffff/0001/fffe/
        # 0040/ffc0. Writemask is per word lane;
        # clear lanes keep the old destination
        # word merging or zero zeroing.
        srcb = [0x7F, 0x80, 0x00, 0xFF, 0x01, 0xFE, 0x40, 0xC0]
        src = pack_bytes(srcb + [9] * 8)
        oldw = [0x1111, 0x2222, 0x3333, 0x4444,
                0x5555, 0x6666, 0x7777, 0x8888]
        old = pack_words(oldw)
        full = [0x007F, 0xFF80, 0x0000, 0xFFFF,
                0x0001, 0xFFFE, 0x0040, 0xFFC0]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0xFF, full),
                        (base(z=1), 0xFF, full),
                        (base(), 0, oldw),
                        (base(z=1), 0, [0] * 8),
                        (base(), 0x55, [0x007F, 0x2222, 0x0000, 0x4444,
                                        0x0001, 0x6666, 0x0040, 0x8888]),
                        (base(z=1), 0x55, [0x007F, 0, 0x0000, 0,
                                           0x0001, 0, 0x0040, 0]),
                        (base(), 0xAA, [0x1111, 0xFF80, 0x3333, 0xFFFF,
                                        0x5555, 0xFFFE, 0x7777, 0xFFC0]),
                        (base(z=1), 0xAA, [0, 0xFF80, 0, 0xFFFF,
                                           0, 0xFFFE, 0, 0xFFC0]),
                        # mask bits above lane 7 ignored
                        (base(), 0x100, oldw),
                        (base(z=1), 0x100, [0] * 8),
                        (base(), 0x1FF, full),
                        (base(), 0xFFFF, full)):
                    m = run(mod, raw, {1: old, 2: src}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_words(want), (raw, mask))
                    self.assertEqual(m.xmm[2], src)
                m = run(mod, HIGH, {9: old, 10: src}, k={7: 0x55})
                self.assertEqual(m.xmm[9], pack_words(
                    [0x007F, 0x2222, 0x0000, 0x4444,
                     0x0001, 0x6666, 0x0040, 0x8888]))
                # memory source (merging and zeroing);
                # memory itself is unchanged
                for raw, mask, want in (
                        (MEM, 0x55, [0x007F, 0x2222, 0x0000, 0x4444,
                                     0x0001, 0x6666, 0x0040, 0x8888]),
                        (MEM_Z, 0x55, [0x007F, 0, 0x0000, 0,
                                       0x0001, 0, 0x0040, 0]),
                        (MEM, 0xFF, full)):
                    m = run(mod, raw, {1: old}, {0: 0x1000},
                            {0x1000: src}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_words(want), (raw, mask))
                    self.assertEqual(m.memory.read(0x1000, 16), src)
                m = run(mod, MEM8, {1: old}, {0: 0x1000},
                        {0x1000: pack_bytes([0xAA] * 8 + srcb)},
                        k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_words(full))
                m = run(mod, SIB, {1: old}, {1: 0x1000, 8: 0x10},
                        {0x1010: src}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], pack_words(full))
                # alias dest = source (native)
                m = run(mod, ALIAS, {2: src}, k={2: 0x55})
                self.assertEqual(m.xmm[2], pack_words(
                    [0x007F, 0xFF00, 0x0000, 0xC040,
                     0x0001, 0x0909, 0x0040, 0x0909]))
                m = run(mod, ALIAS, {2: src}, k={2: 0xFF})
                self.assertEqual(m.xmm[2], pack_words(full))
                m = run(mod, ALIAS, {2: src}, k={2: 0})
                self.assertEqual(m.xmm[2], pack_words(
                    [0x807F, 0xFF00, 0xFE01, 0xC040,
                     0x0909, 0x0909, 0x0909, 0x0909]))
                m = run(mod, ALIAS_Z, {2: src}, k={2: 0x55})
                self.assertEqual(m.xmm[2], pack_words(
                    [0x007F, 0, 0x0000, 0, 0x0001, 0, 0x0040, 0]))


if __name__ == "__main__":
    unittest.main()
