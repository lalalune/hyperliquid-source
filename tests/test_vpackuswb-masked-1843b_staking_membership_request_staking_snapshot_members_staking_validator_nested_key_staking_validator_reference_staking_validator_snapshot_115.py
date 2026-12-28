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


# vpackuswb xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0x6D, 0x8A if z else 0x0A, 0x67, 0xCB]


HIGH = [0x62, 0x51, 0x2D, 0x0F, 0x67, 0xCB]  # xmm9{k7}, xmm10, xmm11
MEM = [0x62, 0xF1, 0x6D, 0x0A, 0x67, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF1, 0x6D, 0x8A, 0x67, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB1, 0x6D, 0x0B, 0x67, 0x0C, 0x01]  # {k3} [rcx+r8]
W1 = [0x62, 0xF1, 0xED, 0x0A, 0x67, 0xCB]  # EVEX.W=1, ignored natively
ALIAS1 = [0x62, 0xF1, 0x6D, 0x0A, 0x67, 0xD3]  # xmm2{k2}, xmm2, xmm3
ALIAS1_Z = [0x62, 0xF1, 0x6D, 0x8A, 0x67, 0xD3]
ALIAS2 = [0x62, 0xF1, 0x6D, 0x0A, 0x67, 0xDB]  # xmm3{k2}, xmm2, xmm3
ALIAS2_Z = [0x62, 0xF1, 0x6D, 0x8A, 0x67, 0xDB]


def pack_bytes(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (8 * lane)
    return result


def pack_words(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFF) << (16 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpackuswb", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, W1)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpackuswb", ("x", 1), ("x", 3), 2 | 2 << 12))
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
                # pp none/F3/F2, m-mmmm 00/0F38/0F3A,
                # opcode 63, dest/src2 xmm17/19, reserved
                # P0 bit, legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x88, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1A, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1A, 0x67, 0x08],
                            [0x62, 0xF1, 0x6D, 0x2A, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4A, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x6A, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x02, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0A, 0x67, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x67, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x67, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x63, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0A, 0x67, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0A, 0x67, 0xCB],
                            [0x62, 0xF5, 0x6D, 0x0A, 0x67, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x0A, 0x67, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x0A, 0x67, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src1/src2 signed words at
        # saturation boundaries, old dest distinct bytes.
        # Low bytes pack src1, high bytes pack src2;
        # mask-clear keeps old merging or zero zeroing.
        s1 = pack_words([-1, 0, 1, 127, 128, 255, 256, 32767])
        s2 = pack_words([-32768, -128, 2, 100, 200, 254, 300, -2])
        old_b = [0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
                 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F]
        old = pack_bytes(old_b)
        packed = [0x00, 0x00, 0x01, 0x7F, 0x80, 0xFF, 0xFF, 0xFF,
                  0x00, 0x00, 0x02, 0x64, 0xC8, 0xFE, 0xFF, 0x00]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0xFFFF, packed),
                        (base(z=1), 0xFFFF, packed),
                        (W1, 0xFFFF, packed),
                        (base(), 0x0000, old_b),
                        (base(z=1), 0x0000, [0] * 16),
                        (base(), 0x5555, [0x00, 0x21, 0x01, 0x43,
                                          0x80, 0x65, 0xFF, 0x87,
                                          0x00, 0xA9, 0x02, 0xCB,
                                          0xC8, 0xED, 0xFF, 0x0F]),
                        (base(z=1), 0x5555, [0x00, 0, 0x01, 0,
                                             0x80, 0, 0xFF, 0,
                                             0x00, 0, 0x02, 0,
                                             0xC8, 0, 0xFF, 0]),
                        (base(), 0xAAAA, [0x10, 0x00, 0x32, 0x7F,
                                          0x54, 0xFF, 0x76, 0xFF,
                                          0x98, 0x00, 0xBA, 0x64,
                                          0xDC, 0xFE, 0xFE, 0x00]),
                        (base(z=1), 0xAAAA, [0, 0x00, 0, 0x7F,
                                             0, 0xFF, 0, 0xFF,
                                             0, 0x00, 0, 0x64,
                                             0, 0xFE, 0, 0x00]),
                        (base(), 0x00FF, packed[:8] + old_b[8:]),
                        (base(z=1), 0x00FF, packed[:8] + [0] * 8),
                        (base(), 0xFF00, old_b[:8] + packed[8:]),
                        (base(z=1), 0xFF00, [0] * 8 + packed[8:]),
                        # mask bits above lane 15 ignored
                        (base(), 0x10000, old_b),
                        (base(z=1), 0x10000, [0] * 16),
                        (base(), 0x15555, [0x00, 0x21, 0x01, 0x43,
                                           0x80, 0x65, 0xFF, 0x87,
                                           0x00, 0xA9, 0x02, 0xCB,
                                           0xC8, 0xED, 0xFF, 0x0F])):
                    m = run(mod, raw, {1: old, 2: s1, 3: s2}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_bytes(want), (raw, mask))
                m = run(mod, HIGH, {10: s1, 11: s2}, k={7: 0x5555})
                self.assertEqual(m.xmm[9], pack_bytes(
                    [0x00, 0, 0x01, 0, 0x80, 0, 0xFF, 0,
                     0x00, 0, 0x02, 0, 0xC8, 0, 0xFF, 0]))
                m = run(mod, MEM, {1: old, 2: s1}, {0: 0x1000},
                        {0x1000: s2}, k={2: 0x5555})
                self.assertEqual(m.xmm[1], pack_bytes(
                    [0x00, 0x21, 0x01, 0x43, 0x80, 0x65, 0xFF, 0x87,
                     0x00, 0xA9, 0x02, 0xCB, 0xC8, 0xED, 0xFF, 0x0F]))
                m = run(mod, MEM16, {1: old, 2: s1}, {0: 0x1000},
                        {0x1000: 0, 0x1010: s2}, k={2: 0x5555})
                self.assertEqual(m.xmm[1], pack_bytes(
                    [0x00, 0, 0x01, 0, 0x80, 0, 0xFF, 0,
                     0x00, 0, 0x02, 0, 0xC8, 0, 0xFF, 0]))
                # alias dest = first source (native)
                m = run(mod, ALIAS1, {2: s1, 3: s2}, k={2: 0x5555})
                self.assertEqual(m.xmm[2], pack_bytes(
                    [0x00, 0xFF, 0x01, 0x00, 0x80, 0x00, 0xFF, 0x00,
                     0x00, 0x00, 0x02, 0x00, 0xC8, 0x01, 0xFF, 0x7F]))
                m = run(mod, ALIAS1, {2: s1, 3: s2}, k={2: 0})
                self.assertEqual(m.xmm[2], s1)
                m = run(mod, ALIAS1_Z, {2: s1, 3: s2}, k={2: 0x5555})
                self.assertEqual(m.xmm[2], pack_bytes(
                    [0x00, 0, 0x01, 0, 0x80, 0, 0xFF, 0,
                     0x00, 0, 0x02, 0, 0xC8, 0, 0xFF, 0]))
                # alias dest = second source (native)
                m = run(mod, ALIAS2, {2: s1, 3: s2}, k={2: 0x5555})
                self.assertEqual(m.xmm[3], pack_bytes(
                    [0x00, 0x80, 0x01, 0xFF, 0x80, 0x00, 0xFF, 0x00,
                     0x00, 0x00, 0x02, 0x00, 0xC8, 0x01, 0xFF, 0xFF]))
                m = run(mod, ALIAS2, {2: s1, 3: s2}, k={2: 0xFFFF})
                self.assertEqual(m.xmm[3], pack_bytes(packed))
                m = run(mod, ALIAS2_Z, {2: s1, 3: s2}, k={2: 0x5555})
                self.assertEqual(m.xmm[3], pack_bytes(
                    [0x00, 0, 0x01, 0, 0x80, 0, 0xFF, 0,
                     0x00, 0, 0x02, 0, 0xC8, 0, 0xFF, 0]))


if __name__ == "__main__":
    unittest.main()
