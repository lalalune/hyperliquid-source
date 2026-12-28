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



# vpmovusqb xmm1{k2}, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x7E, 0x8A if z else 0x0A, 0x12, 0xD9]


HIGH = [0x62, 0x52, 0x7E, 0x0F, 0x12, 0xD9]  # xmm9{k7}, xmm11
HIGH_Z = [0x62, 0x52, 0x7E, 0x8F, 0x12, 0xD9]
ALIAS = [0x62, 0xF2, 0x7E, 0x0A, 0x12, 0xDB]  # xmm3{k2}, xmm3
ALIAS_Z = [0x62, 0xF2, 0x7E, 0x8A, 0x12, 0xDB]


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
                                 ("vpmovusqb", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7))
                # unmasked, z without mask, memory dest
                # (masked merging and zeroing, disp8),
                # EVEX.b, L'L, V'=0, pp none/66/F2, W=1,
                # vvvv != 1111, U=0, m-mmmm 00/0F/0F3A,
                # opcode 10/11/13/22/32, dest17/src19,
                # P0 bit, legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x7E, 0x08, 0x12, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x88, 0x12, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x12, 0x18],
                            [0x62, 0xF2, 0x7E, 0x8A, 0x12, 0x18],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x12, 0x58, 0x01],
                            [0x62, 0xF2, 0x7E, 0x1A, 0x12, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x2A, 0x12, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x4A, 0x12, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x6A, 0x12, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x02, 0x12, 0xD9],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x12, 0xD9],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x12, 0xD9],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x12, 0xD9],
                            [0x62, 0xF2, 0xFE, 0x0A, 0x12, 0xD9],
                            [0x62, 0xF2, 0x76, 0x0A, 0x12, 0xD9],
                            [0x62, 0xF2, 0x7A, 0x0A, 0x12, 0xD9],
                            [0x62, 0xF0, 0x7E, 0x0A, 0x12, 0xD9],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x12, 0xD9],
                            [0x62, 0xF3, 0x7E, 0x0A, 0x12, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x10, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x11, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x13, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x22, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x32, 0xD9],
                            [0x62, 0xB2, 0x7E, 0x0A, 0x12, 0xD9],
                            [0x62, 0xE2, 0x7E, 0x0A, 0x12, 0xD9],
                            [0x62, 0xF6, 0x7E, 0x0A, 0x12, 0xD9],
                            [0x66, 0x62, 0xF2, 0x7E, 0x0A, 0x12, 0xD9],
                            [0x48, 0x62, 0xF2, 0x7E, 0x0A, 0x12, 0xD9]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: source qwords
        # 0xfffffffffffffffb / 300 both unsigned-
        # saturate to 0xff in dest low two bytes
        # (the negative-looking lane is a huge
        # unsigned lane, clamping to 0xff, never
        # 0); upper fourteen dest bytes always
        # zero, merging too. Writemask is per
        # byte lane over 2 lanes.
        s = ((1 << 64) - 5) | (300 << 64)
        oldb = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x0F]
        old = pack_bytes(oldb)
        zero14 = [0] * 14
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0x3, [0xFF, 0xFF] + zero14),
                        (base(z=1), 0x3, [0xFF, 0xFF] + zero14),
                        (base(), 0, oldb[:2] + zero14),
                        (base(z=1), 0, [0] * 16),
                        (base(), 0x1, [0xFF, 0x22] + zero14),
                        (base(z=1), 0x1, [0xFF, 0] + zero14),
                        (base(), 0x2, [0x11, 0xFF] + zero14),
                        (base(z=1), 0x2, [0, 0xFF] + zero14),
                        # mask bits above lane 1 ignored
                        (base(), 0x4, oldb[:2] + zero14),
                        (base(z=1), 0x4, [0] * 16),
                        (base(), 0x7, [0xFF, 0xFF] + zero14),
                        (base(), 0xFFFF, [0xFF, 0xFF] + zero14)):
                    m = run(mod, raw, {1: old, 3: s}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_bytes(want), (raw, mask))
                m = run(mod, HIGH, {9: old, 11: s}, k={7: 0x1})
                self.assertEqual(m.xmm[9], pack_bytes([0xFF, 0x22] + zero14))
                m = run(mod, HIGH_Z, {9: old, 11: s}, k={7: 0x1})
                self.assertEqual(m.xmm[9], pack_bytes([0xFF, 0] + zero14))
                # alias dest = source (native): clear lane
                # keeps old (source) byte 0xff merging,
                # mask 0 keeps old low bytes fb/ff,
                # upper fourteen zeroed even at mask 0
                m = run(mod, ALIAS, {3: s}, k={2: 0x1})
                self.assertEqual(m.xmm[3], pack_bytes([0xFF, 0xFF] + zero14))
                m = run(mod, ALIAS, {3: s}, k={2: 0})
                self.assertEqual(m.xmm[3], pack_bytes([0xFB, 0xFF] + zero14))
                m = run(mod, ALIAS_Z, {3: s}, k={2: 0x1})
                self.assertEqual(m.xmm[3], pack_bytes([0xFF, 0] + zero14))
                # further native saturation vectors, mask 3
                for a, b, want in ((0, 255, [0, 0xFF]),
                                   (1, 254, [1, 254]),
                                   (255, 256, [0xFF, 0xFF]),
                                   ((1 << 64) - 1, (1 << 63) - 1,
                                    [0xFF, 0xFF]),
                                   (128, (1 << 64) - 128, [128, 0xFF]),
                                   (1 << 63, 42, [0xFF, 42])):
                    m = run(mod, base(), {1: old, 3: a | (b << 64)},
                            k={2: 3})
                    self.assertEqual(m.xmm[1],
                                     pack_bytes(want + zero14), (a, b))


if __name__ == "__main__":
    unittest.main()
