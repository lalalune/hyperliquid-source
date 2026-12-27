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


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vpmaddubsw xmm3, xmm1, xmm2
CASE = [0xC4, 0xE2, 0x71, 0x04, 0xDA]


def pack_bytes(values):
    return sum((v & 0xFF) << (8 * i) for i, v in enumerate(values))


def pack_words(values):
    return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(values))


# Native vectors: (src1 unsigned bytes, src2 signed bytes,
# dest signed words).  Covers saturation at both ends,
# the unsigned-by-signed asymmetry, exact -32768, and
# mixed signs.
VECTORS = [
    ([255] * 16, [127] * 16, [32767] * 8),
    ([255] * 16, [0x80] * 16, [-32768] * 8),
    ([200, 3] + [0] * 14, [2, 0xFC] + [0] * 14,
     [388] + [0] * 7),
    ([255, 255, 128, 128, 129, 128, 255, 0] + [0] * 8,
     [64, 64, 0x80, 0x80, 0x80, 0x80, 127, 0] + [0] * 8,
     [32640, -32768, -32768, 32385] + [0] * 4),
    ([0, 1, 2, 3, 127, 128, 200, 255,
      10, 20, 30, 40, 50, 60, 70, 80],
     [1, 0xFF, 2, 0xFE, 127, 0x80, 0x81, 127,
      5, 0xF6, 7, 0xF8, 9, 0xFA, 11, 0xFC],
     [-1, -2, -255, 6985, -150, -110, 90, 450]),
    ([0] * 16, [0x80] * 16, [0] * 8),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vpmaddubsw", ("x", 3), ("x", 2), 1, 5))
                # W=1 (ignored, native)
                row = dec(mod, [0xC4, 0xE2, 0xF1, 0x04, 0xDA])
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vpmaddubsw", ("x", 3), ("x", 2), 1, 5))
                # vpmaddubsw xmm11, xmm9, xmm10
                row = dec(mod, [0xC4, 0x42, 0x31, 0x04, 0xDA])
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 11), ("x", 10), 9, 5))
                # First source xmm15 via VEX.vvvv
                row = dec(mod, [0xC4, 0xE2, 0x01, 0x04, 0xDA])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 3), ("x", 2), 15))
                # Memory second source, disp8 unscaled
                row = dec(mod, [0xC4, 0xE2, 0x71, 0x04, 0x58, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vpmaddubsw", ("x", 3), "m", 16, 1, 6))
                row = dec(mod, [0xC4, 0xE2, 0x71, 0x04, 0x58, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1 (256-bit form), pp none/F3/F2 (#UD
                # native), m-mmmm 0F/0F3A/none (#UD native),
                # legacy prefix or REX before VEX, EVEX
                for raw in ([0xC4, 0xE2, 0x75, 0x04, 0xDA],
                            [0xC4, 0xE2, 0x70, 0x04, 0xDA],
                            [0xC4, 0xE2, 0x72, 0x04, 0xDA],
                            [0xC4, 0xE2, 0x73, 0x04, 0xDA],
                            [0xC4, 0xE1, 0x71, 0x04, 0xDA],
                            [0xC4, 0xE3, 0x71, 0x04, 0xDA],
                            [0xC4, 0xE0, 0x71, 0x04, 0xDA],
                            [0x66, 0xC4, 0xE2, 0x71, 0x04, 0xDA],
                            [0xF2, 0xC4, 0xE2, 0x71, 0x04, 0xDA],
                            [0x48, 0xC4, 0xE2, 0x71, 0x04, 0xDA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x04, 0xDA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)
                # 2-byte VEX and other opcodes are other
                # instructions, never vpmaddubsw
                for raw in ([0xC5, 0x71, 0x04, 0xDA],
                            [0xC4, 0xE2, 0x71, 0x05, 0xDA],
                            [0xC4, 0xE2, 0x71, 0x00, 0xDA]):
                    try:
                        self.assertNotEqual(dec(mod, raw).op, "vpmaddubsw")
                    except mod.EvidenceError:
                        pass

    def test_execute(self):
        for mod in MODS:
            for src1, src2, words in VECTORS:
                with self.subTest(mod=mod.__name__, src1=src1[:2]):
                    m = run(mod, CASE,
                            {1: pack_bytes(src1), 2: pack_bytes(src2),
                             3: (1 << 128) - 1})
                    self.assertEqual(m.xmm[3], pack_words(words))
                    self.assertEqual(m.xmm[1], pack_bytes(src1))
                    self.assertEqual(m.xmm[2], pack_bytes(src2))
            with self.subTest(mod=mod.__name__, op="mem"):
                src1, src2, words = VECTORS[4]
                m = run(mod, [0xC4, 0xE2, 0x71, 0x04, 0x58, 0x10],
                        {1: pack_bytes(src1), 3: (1 << 128) - 1},
                        {0: 0x1000}, {0x1010: pack_bytes(src2)})
                self.assertEqual(m.xmm[3], pack_words(words))
            with self.subTest(mod=mod.__name__, op="high-regs"):
                src1, src2, words = VECTORS[4]
                m = run(mod, [0xC4, 0x42, 0x31, 0x04, 0xDA],
                        {9: pack_bytes(src1), 10: pack_bytes(src2),
                         11: (1 << 128) - 1})
                self.assertEqual(m.xmm[11], pack_words(words))
            with self.subTest(mod=mod.__name__, op="w1"):
                src1, src2, words = VECTORS[2]
                m = run(mod, [0xC4, 0xE2, 0xF1, 0x04, 0xDA],
                        {1: pack_bytes(src1), 2: pack_bytes(src2)})
                self.assertEqual(m.xmm[3], pack_words(words))
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # vpmaddubsw xmm1, xmm1, xmm2
                src1, src2, words = VECTORS[4]
                m = run(mod, [0xC4, 0xE2, 0x71, 0x04, 0xCA],
                        {1: pack_bytes(src1), 2: pack_bytes(src2)})
                self.assertEqual(m.xmm[1], pack_words(words))
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                # vpmaddubsw xmm2, xmm1, xmm2
                src1, src2, words = VECTORS[4]
                m = run(mod, [0xC4, 0xE2, 0x71, 0x04, 0xD2],
                        {1: pack_bytes(src1), 2: pack_bytes(src2)})
                self.assertEqual(m.xmm[2], pack_words(words))


if __name__ == "__main__":
    unittest.main()
