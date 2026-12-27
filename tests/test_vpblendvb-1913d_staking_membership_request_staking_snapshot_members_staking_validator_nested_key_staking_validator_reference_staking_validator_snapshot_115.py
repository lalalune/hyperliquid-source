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


# vpblendvb xmm1, xmm2, xmm3, xmm4
CASE = [0xC4, 0xE3, 0x69, 0x4C, 0xCB, 0x40]


def packb(values):
    return sum((v & 0xFF) << (8 * i)
               for i, v in enumerate(values))


S1 = packb(range(16))
S2 = packb([0xA0 + i for i in range(16)])
MASK = packb([0x80 if i % 3 == 0 else 0x7F if i % 3 == 1 else 0xFF
              for i in range(16)])
EXPECT = packb([0xA0, 0x01, 0xA2, 0xA3, 0x04, 0xA5, 0xA6, 0x07,
                0xA8, 0xA9, 0x0A, 0xAB, 0xAC, 0x0D, 0xAE, 0xAF])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.target, row.size),
                                 ("vpblendvb", ("x", 1), ("x", 3), 2, 4, 6))
                # imm8 low nibble is ignored
                row = dec(mod, [0xC4, 0xE3, 0x69, 0x4C, 0xCB, 0x4F])
                self.assertEqual((row.op, row.target), ("vpblendvb", 4))
                # vpblendvb xmm9, xmm10, xmm11, xmm12
                row = dec(mod, [0xC4, 0x43, 0x29, 0x4C, 0xCB, 0xC0])
                self.assertEqual((row.a, row.b, row.cc, row.target),
                                 (("x", 9), ("x", 11), 10, 12))
                # vpblendvb xmm1, xmm2, [rax+16], xmm5
                row = dec(mod, [0xC4, 0xE3, 0x69, 0x4C, 0x48, 0x10, 0x50])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.target, row.size),
                                 ("vpblendvb", ("x", 1), "m", 16, 2, 5, 7))
                # vpblendvb xmm1, xmm2, [rax-16], xmm5
                row = dec(mod, [0xC4, 0xE3, 0x69, 0x4C, 0x48, 0xF0, 0x50])
                self.assertEqual((row.b[0], row.b[4], row.target),
                                 ("m", -16, 5))
                # L=1 ymm form, W=1 (faults natively),
                # pp none/F3/F2, m-mmmm 0F/0F38/none,
                # opcode 4B, legacy 66/F3 prefix or
                # REX before VEX, 2-byte VEX, and the
                # nonexistent EVEX form are rejected.
                for raw in ([0xC4, 0xE3, 0x6D, 0x4C, 0xCB, 0x40],
                            [0xC4, 0xE3, 0xE9, 0x4C, 0xCB, 0x40],
                            [0xC4, 0xE3, 0x68, 0x4C, 0xCB, 0x40],
                            [0xC4, 0xE3, 0x6A, 0x4C, 0xCB, 0x40],
                            [0xC4, 0xE3, 0x6B, 0x4C, 0xCB, 0x40],
                            [0xC4, 0xE1, 0x69, 0x4C, 0xCB, 0x40],
                            [0xC4, 0xE2, 0x69, 0x4C, 0xCB, 0x40],
                            [0xC4, 0xE0, 0x69, 0x4C, 0xCB, 0x40],
                            [0xC4, 0xE3, 0x69, 0x4B, 0xCB, 0x40],
                            [0x66, 0xC4, 0xE3, 0x69, 0x4C, 0xCB, 0x40],
                            [0xF3, 0xC4, 0xE3, 0x69, 0x4C, 0xCB, 0x40],
                            [0x48, 0xC4, 0xE3, 0x69, 0x4C, 0xCB, 0x40],
                            [0xC5, 0xF1, 0x4C, 0xCB, 0x40],
                            [0x62, 0xF3, 0x6D, 0x08, 0x4C, 0xCB, 0x40]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # Native vector: mask sign bit set
                # (0x80/0xff) selects the second
                # source byte, clear (0x7f) the first.
                m = run(mod, CASE, {1: S2, 2: S1, 3: S2, 4: MASK})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], S1)
                self.assertEqual(m.xmm[3], S2)
                self.assertEqual(m.xmm[4], MASK)
            with self.subTest(mod=mod.__name__, op="lownib"):
                m = run(mod, [0xC4, 0xE3, 0x69, 0x4C, 0xCB, 0x4F],
                        {2: S1, 3: S2, 4: MASK})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x43, 0x29, 0x4C, 0xCB, 0xC0],
                        {10: S1, 11: S2, 12: MASK})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0xC4, 0xE3, 0x69, 0x4C, 0x48, 0x10, 0x50],
                        {2: S1, 5: MASK}, {0: 0x1000}, {0x1010: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC4, 0xE3, 0x69, 0x4C, 0x48, 0xF0, 0x50],
                        {2: S1, 5: MASK}, {0: 0x1000}, {0x0FF0: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # vpblendvb xmm2, xmm2, xmm3, xmm4
                m = run(mod, [0xC4, 0xE3, 0x69, 0x4C, 0xD3, 0x40],
                        {2: S1, 3: S2, 4: MASK})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                # vpblendvb xmm3, xmm2, xmm3, xmm4
                m = run(mod, [0xC4, 0xE3, 0x69, 0x4C, 0xDB, 0x40],
                        {2: S1, 3: S2, 4: MASK})
                self.assertEqual(m.xmm[3], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-mask"):
                # vpblendvb xmm4, xmm2, xmm3, xmm4
                m = run(mod, [0xC4, 0xE3, 0x69, 0x4C, 0xE3, 0x40],
                        {2: S1, 3: S2, 4: MASK})
                self.assertEqual(m.xmm[4], EXPECT)
            with self.subTest(mod=mod.__name__, op="mask-xmm0"):
                # mask explicitly xmm0 via imm8 0x00;
                # no implicit xmm0 is involved
                m = run(mod, [0xC4, 0xE3, 0x69, 0x4C, 0xCB, 0x00],
                        {0: MASK, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)


if __name__ == "__main__":
    unittest.main()
