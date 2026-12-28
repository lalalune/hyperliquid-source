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



# vmovdqu16 xmm1{k2}, xmm3 store encoding (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0xFF, 0x8A if z else 0x0A, 0x7F, 0xD9]


HIGH = [0x62, 0x51, 0xFF, 0x0F, 0x7F, 0xD9]  # xmm9{k7}, xmm11
HIGH_Z = [0x62, 0x51, 0xFF, 0x8F, 0x7F, 0xD9]
ALIAS = [0x62, 0xF1, 0xFF, 0x0A, 0x7F, 0xDB]  # xmm3{k2}, xmm3
ALIAS_Z = [0x62, 0xF1, 0xFF, 0x8A, 0x7F, 0xDB]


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
                                 ("vmovdqu16", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7))
                # unmasked, z without mask, memory dest
                # (masked merging and zeroing, disp8),
                # load 6F, EVEX.b, L'L, V'=0, pp none/
                # 66/F3, W=0 variants, vvvv != 1111,
                # U=0, m-mmmm 00/0F38/0F3A, dest17/
                # src19, P0 bit, legacy prefix or REX
                for raw in ([0x62, 0xF1, 0xFF, 0x08, 0x7F, 0xD9],
                            [0x62, 0xF1, 0xFF, 0x88, 0x7F, 0xD9],
                            [0x62, 0xF1, 0xFF, 0x0A, 0x7F, 0x18],
                            [0x62, 0xF1, 0xFF, 0x8A, 0x7F, 0x18],
                            [0x62, 0xF1, 0xFF, 0x0A, 0x7F, 0x58, 0x01],
                            [0x62, 0xF1, 0xFF, 0x0A, 0x6F, 0xD9],
                            [0x62, 0xF1, 0xFF, 0x1A, 0x7F, 0xD9],
                            [0x62, 0xF1, 0xFF, 0x2A, 0x7F, 0xD9],
                            [0x62, 0xF1, 0xFF, 0x4A, 0x7F, 0xD9],
                            [0x62, 0xF1, 0xFF, 0x6A, 0x7F, 0xD9],
                            [0x62, 0xF1, 0xFF, 0x02, 0x7F, 0xD9],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x7F, 0xD9],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x7F, 0xD9],
                            [0x62, 0xF1, 0xFE, 0x0A, 0x7F, 0xD9],
                            [0x62, 0xF1, 0x7F, 0x0A, 0x7F, 0xD9],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x7F, 0xD9],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x7F, 0xD9],
                            [0x62, 0xF1, 0xBF, 0x0A, 0x7F, 0xD9],
                            [0x62, 0xF1, 0xFB, 0x0A, 0x7F, 0xD9],
                            [0x62, 0xF0, 0xFF, 0x0A, 0x7F, 0xD9],
                            [0x62, 0xF2, 0xFF, 0x0A, 0x7F, 0xD9],
                            [0x62, 0xF3, 0xFF, 0x0A, 0x7F, 0xD9],
                            [0x62, 0xB1, 0xFF, 0x0A, 0x7F, 0xD9],
                            [0x62, 0xE1, 0xFF, 0x0A, 0x7F, 0xD9],
                            [0x62, 0xF5, 0xFF, 0x0A, 0x7F, 0xD9],
                            [0x66, 0x62, 0xF1, 0xFF, 0x0A, 0x7F, 0xD9],
                            [0x48, 0x62, 0xF1, 0xFF, 0x0A, 0x7F, 0xD9]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest words
        # 1111..8888, source words 8001..8008,
        # per-word writemask over 8 lanes.
        oldw = [0x1111, 0x2222, 0x3333, 0x4444,
                0x5555, 0x6666, 0x7777, 0x8888]
        srcw = [0x8001, 0x8002, 0x8003, 0x8004,
                0x8005, 0x8006, 0x8007, 0x8008]
        old, s = pack_words(oldw), pack_words(srcw)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0, oldw),
                        (base(z=1), 0, [0] * 8),
                        (base(), 0x55, [0x8001, 0x2222, 0x8003, 0x4444,
                                        0x8005, 0x6666, 0x8007, 0x8888]),
                        (base(z=1), 0x55, [0x8001, 0, 0x8003, 0,
                                           0x8005, 0, 0x8007, 0]),
                        (base(), 0xAA, [0x1111, 0x8002, 0x3333, 0x8004,
                                        0x5555, 0x8006, 0x7777, 0x8008]),
                        (base(z=1), 0xAA, [0, 0x8002, 0, 0x8004,
                                           0, 0x8006, 0, 0x8008]),
                        (base(), 0xFF, srcw),
                        (base(z=1), 0xFF, srcw),
                        (base(), 0x0F, srcw[:4] + oldw[4:]),
                        (base(z=1), 0x0F, srcw[:4] + [0] * 4),
                        # mask bits above lane 7 ignored
                        (base(), 0x100, oldw),
                        (base(z=1), 0x100, [0] * 8),
                        (base(), 0x1FF, srcw),
                        (base(), 0x01, [0x8001] + oldw[1:]),
                        (base(z=1), 0x80, [0] * 7 + [0x8008])):
                    m = run(mod, raw, {1: old, 3: s}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_words(want), (raw, mask))
                    self.assertEqual(m.xmm[3], s)
                m = run(mod, HIGH, {9: old, 11: s}, k={7: 0x55})
                self.assertEqual(m.xmm[9], pack_words(
                    [0x8001, 0x2222, 0x8003, 0x4444,
                     0x8005, 0x6666, 0x8007, 0x8888]))
                m = run(mod, HIGH_Z, {9: old, 11: s}, k={7: 0x55})
                self.assertEqual(m.xmm[9], pack_words(
                    [0x8001, 0, 0x8003, 0, 0x8005, 0, 0x8007, 0]))
                # alias dest = source (native)
                m = run(mod, ALIAS, {3: s}, k={2: 0x55})
                self.assertEqual(m.xmm[3], s)
                m = run(mod, ALIAS_Z, {3: s}, k={2: 0x55})
                self.assertEqual(m.xmm[3], pack_words(
                    [0x8001, 0, 0x8003, 0, 0x8005, 0, 0x8007, 0]))


if __name__ == "__main__":
    unittest.main()
