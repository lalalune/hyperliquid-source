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
    machine.k = [0] * 8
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


# vpblendw xmm1, xmm2, xmm3, 0xa5
CASE = [0xC4, 0xE3, 0x69, 0x0E, 0xCB, 0xA5]


def packw(lanes):
    return sum((v & 0xFFFF) << (16 * i)
               for i, v in enumerate(lanes))


S1 = packw([0x1111, 0x2222, 0x3333, 0x4444,
            0x5555, 0x6666, 0x7777, 0x8888])
S2 = packw([0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD,
            0xEEEE, 0xFFFF, 0x9999, 0x1234])
A5 = packw([0xAAAA, 0x2222, 0xCCCC, 0x4444,
            0x5555, 0xFFFF, 0x7777, 0x1234])
X3C = packw([0x1111, 0x2222, 0xCCCC, 0xDDDD,
             0xEEEE, 0xFFFF, 0x7777, 0x8888])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vpblendw", ("x", 1), ("x", 3),
                                  2 | (0xA5 << 8), 6))
                # W=1 is ignored (WIG): same decode
                row = dec(mod, [0xC4, 0xE3, 0xE9, 0x0E, 0xCB, 0xA5])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpblendw", ("x", 1), ("x", 3),
                                  2 | (0xA5 << 8)))
                # vpblendw xmm7, xmm15, [rax+16], 0x3c
                row = dec(mod, [0xC4, 0xE3, 0x01, 0x0E, 0x78, 0x10, 0x3C])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vpblendw", ("x", 7), "m", 16,
                                  15 | (0x3C << 8), 7))
                # vpblendw xmm1, xmm2, [rax-16], 0xa5 (disp8 unscaled)
                row = dec(mod, [0xC4, 0xE3, 0x69, 0x0E, 0x48, 0xF0, 0xA5])
                self.assertEqual((row.a, row.b[0], row.b[4], row.cc),
                                 (("x", 1), "m", -16, 2 | (0xA5 << 8)))
                # vpblendw xmm11, xmm15, xmm12, 0x3c (R/B cleared)
                row = dec(mod, [0xC4, 0x43, 0x01, 0x0E, 0xDC, 0x3C])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 12), 15 | (0x3C << 8)))
                # RIP-relative: disp32 0x100, imm8 after it,
                # target relative to end of instruction (size 10)
                row = dec(mod, [0xC4, 0xE3, 0x69, 0x0E, 0x0D,
                                0x00, 0x01, 0x00, 0x00, 0xA5])
                self.assertEqual((row.b, row.size),
                                 (("m", None, None, 1, 266, False), 10))
                # pp none/F3/F2, m-mmmm 0F/0F38/none,
                # L=1 256-bit ymm form (separate valid),
                # other opcode, 66/F2/F3/REX prefix
                # before VEX, 2-byte VEX.
                for raw in ([0xC4, 0xE3, 0x68, 0x0E, 0xCB, 0xA5],
                            [0xC4, 0xE3, 0x6A, 0x0E, 0xCB, 0xA5],
                            [0xC4, 0xE3, 0x6B, 0x0E, 0xCB, 0xA5],
                            [0xC4, 0xE1, 0x69, 0x0E, 0xCB, 0xA5],
                            [0xC4, 0xE2, 0x69, 0x0E, 0xCB, 0xA5],
                            [0xC4, 0xE0, 0x69, 0x0E, 0xCB, 0xA5],
                            [0xC4, 0xE3, 0x6D, 0x0E, 0xCB, 0xA5],
                            [0xC4, 0xE3, 0x69, 0xFF, 0xCB, 0xA5],
                            [0x66, 0xC4, 0xE3, 0x69, 0x0E, 0xCB, 0xA5],
                            [0xF2, 0xC4, 0xE3, 0x69, 0x0E, 0xCB, 0xA5],
                            [0xF3, 0xC4, 0xE3, 0x69, 0x0E, 0xCB, 0xA5],
                            [0x48, 0xC4, 0xE3, 0x69, 0x0E, 0xCB, 0xA5],
                            [0xC5, 0xF1, 0x0E, 0xCB, 0xA5]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors: S1 words 1111 2222 3333 4444
            # 5555 6666 7777 8888, S2 aaaa bbbb cccc dddd
            # eeee ffff 9999 1234; imm8 bit set takes S2 lane.
            cases = [
                (0x00, S1),
                (0xFF, S2),
                (0xA5, A5),
                (0x3C, X3C),
                (0x01, packw([0xAAAA, 0x2222, 0x3333, 0x4444,
                              0x5555, 0x6666, 0x7777, 0x8888])),
                (0x80, packw([0x1111, 0x2222, 0x3333, 0x4444,
                              0x5555, 0x6666, 0x7777, 0x1234])),
            ]
            for imm8, expect in cases:
                with self.subTest(mod=mod.__name__, imm8=imm8):
                    raw = [0xC4, 0xE3, 0x69, 0x0E, 0xCB, imm8]
                    m = run(mod, raw, {2: S1, 3: S2})
                    self.assertEqual(m.xmm[1], expect)
            with self.subTest(mod=mod.__name__, op="w1"):
                m = run(mod, [0xC4, 0xE3, 0xE9, 0x0E, 0xCB, 0xA5],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[1], A5)
            with self.subTest(mod=mod.__name__, op="mem+16"):
                # vpblendw xmm7, xmm15, [rax+16], 0x3c
                m = run(mod, [0xC4, 0xE3, 0x01, 0x0E, 0x78, 0x10, 0x3C],
                        {15: S1}, {0: 0x1000}, {0x1010: S2})
                self.assertEqual(m.xmm[7], X3C)
            with self.subTest(mod=mod.__name__, op="mem-16"):
                m = run(mod, [0xC4, 0xE3, 0x69, 0x0E, 0x48, 0xF0, 0xA5],
                        {2: S1}, {0: 0x1000}, {0x0FF0: S2})
                self.assertEqual(m.xmm[1], A5)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x43, 0x01, 0x0E, 0xDC, 0x3C],
                        {15: S1, 12: S2})
                self.assertEqual(m.xmm[11], X3C)
            with self.subTest(mod=mod.__name__, op="alias-dest-src1"):
                # vpblendw xmm2, xmm2, xmm3, 0xa5
                m = run(mod, [0xC4, 0xE3, 0x69, 0x0E, 0xD3, 0xA5],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[2], A5)
            with self.subTest(mod=mod.__name__, op="alias-dest-src2"):
                # vpblendw xmm3, xmm2, xmm3, 0x3c
                m = run(mod, [0xC4, 0xE3, 0x69, 0x0E, 0xDB, 0x3C],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[3], X3C)
            with self.subTest(mod=mod.__name__, op="same-source"):
                # vpblendw xmm1, xmm2, xmm2, 0xa5
                m = run(mod, [0xC4, 0xE3, 0x69, 0x0E, 0xCA, 0xA5],
                        {2: S1})
                self.assertEqual(m.xmm[1], S1)


if __name__ == "__main__":
    unittest.main()
