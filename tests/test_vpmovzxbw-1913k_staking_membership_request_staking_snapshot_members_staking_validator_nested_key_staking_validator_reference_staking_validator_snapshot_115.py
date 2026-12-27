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


# vpmovzxbw xmm1, xmm2
CASE = [0xC4, 0xE2, 0x79, 0x30, 0xCA]


def packw(words):
    return sum((v & 0xFFFF) << (16 * i)
               for i, v in enumerate(words))


SRC_BYTES = [0x01, 0x7F, 0x80, 0xFF, 0x00, 0x5A, 0xA5, 0x3C]
# Upper half is junk: must be ignored (64-bit source).
SRC = sum(b << (8 * i) for i, b in enumerate(SRC_BYTES))     | (0x44332211EFBEEFDE << 64)
EXPECT = packw(SRC_BYTES)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vpmovzxbw", ("x", 1), ("x", 2), None, 5))
                # W=1 is ignored (WIG): same decode
                row = dec(mod, [0xC4, 0xE2, 0xF9, 0x30, 0xCA])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmovzxbw", ("x", 1), ("x", 2), None))
                # vpmovzxbw xmm9, xmm10
                row = dec(mod, [0xC4, 0x42, 0x79, 0x30, 0xCA])
                self.assertEqual((row.a, row.b), (("x", 9), ("x", 10)))
                # vpmovzxbw xmm1, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC4, 0xE2, 0x79, 0x30, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vpmovzxbw", ("x", 1), "m", 16, None, 6))
                # vpmovzxbw xmm1, [rax-16]
                row = dec(mod, [0xC4, 0xE2, 0x79, 0x30, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1 ymm form, pp none/F3/F2, m-mmmm
                # 0F/0F3A/none, opcode 31 vpmovzxbd,
                # VEX.vvvv other than 1111 (native #UD),
                # legacy 66/F3 prefix or REX before VEX,
                # 2-byte VEX, and the EVEX form are
                # rejected.
                for raw in ([0xC4, 0xE2, 0x7D, 0x30, 0xCA],
                            [0xC4, 0xE2, 0x78, 0x30, 0xCA],
                            [0xC4, 0xE2, 0x7A, 0x30, 0xCA],
                            [0xC4, 0xE2, 0x7B, 0x30, 0xCA],
                            [0xC4, 0xE1, 0x79, 0x30, 0xCA],
                            [0xC4, 0xE3, 0x79, 0x30, 0xCA],
                            [0xC4, 0xE0, 0x79, 0x30, 0xCA],
                            [0xC4, 0xE2, 0x79, 0x31, 0xCA],
                            [0xC4, 0xE2, 0x71, 0x30, 0xCA],
                            [0x66, 0xC4, 0xE2, 0x79, 0x30, 0xCA],
                            [0xF3, 0xC4, 0xE2, 0x79, 0x30, 0xCA],
                            [0x48, 0xC4, 0xE2, 0x79, 0x30, 0xCA],
                            [0xC5, 0xF9, 0x30, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x09, 0x30, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # Native vector: low 8 bytes zero-
                # extended, upper source half ignored.
                m = run(mod, CASE, {1: 0xFFFF, 2: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC)
            with self.subTest(mod=mod.__name__, op="w1"):
                m = run(mod, [0xC4, 0xE2, 0xF9, 0x30, 0xCA], {2: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x42, 0x79, 0x30, 0xCA], {10: SRC})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0xC4, 0xE2, 0x79, 0x30, 0x48, 0x10],
                        {}, {0: 0x1000},
                        {0x1010: SRC & ((1 << 64) - 1)})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC4, 0xE2, 0x79, 0x30, 0x48, 0xF0],
                        {}, {0: 0x1000},
                        {0x0FF0: SRC & ((1 << 64) - 1)})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpmovzxbw xmm1, xmm1
                m = run(mod, [0xC4, 0xE2, 0x79, 0x30, 0xC9], {1: SRC})
                self.assertEqual(m.xmm[1], EXPECT)


if __name__ == "__main__":
    unittest.main()
