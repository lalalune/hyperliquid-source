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


# vpblendd xmm1, xmm2, xmm3, 0x0a
CASE = [0xC4, 0xE3, 0x69, 0x02, 0xCB, 0x0A]


def packd(lanes):
    return sum((v & 0xFFFFFFFF) << (32 * i)
               for i, v in enumerate(lanes))


S1 = packd([0x11111111, 0x22222222, 0x33333333, 0x44444444])
S2 = packd([0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vpblendd", ("x", 1), ("x", 3),
                                  2 | (0x0A << 8), 6))
                # vpblendd xmm7, xmm15, [rax+16], 0x05
                row = dec(mod, [0xC4, 0xE3, 0x01, 0x02, 0x78, 0x10, 0x05])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vpblendd", ("x", 7), "m", 16,
                                  15 | (0x05 << 8), 7))
                # vpblendd xmm1, xmm2, [rax-16], 0x0a (disp8 unscaled)
                row = dec(mod, [0xC4, 0xE3, 0x69, 0x02, 0x48, 0xF0, 0x0A])
                self.assertEqual((row.a, row.b[0], row.b[4], row.cc),
                                 (("x", 1), "m", -16, 2 | (0x0A << 8)))
                # vpblendd xmm11, xmm15, xmm12, 0x05 (R/B cleared)
                row = dec(mod, [0xC4, 0x43, 0x01, 0x02, 0xDC, 0x05])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 12), 15 | (0x05 << 8)))
                # RIP-relative: disp32 0x100, imm8 after it,
                # target relative to end of instruction (size 10)
                row = dec(mod, [0xC4, 0xE3, 0x69, 0x02, 0x0D,
                                0x00, 0x01, 0x00, 0x00, 0x0A])
                self.assertEqual((row.b, row.size),
                                 (("m", None, None, 1, 266, False), 10))
                # W=1, pp none/F3/F2, m-mmmm 0F/0F38/none,
                # L=1 256-bit ymm form (separate valid),
                # opcode 04 (vpermilps, separate),
                # 66/F2/F3/REX prefix before VEX.
                for raw in ([0xC4, 0xE3, 0xE9, 0x02, 0xCB, 0x0A],
                            [0xC4, 0xE3, 0x68, 0x02, 0xCB, 0x0A],
                            [0xC4, 0xE3, 0x6A, 0x02, 0xCB, 0x0A],
                            [0xC4, 0xE3, 0x6B, 0x02, 0xCB, 0x0A],
                            [0xC4, 0xE1, 0x69, 0x02, 0xCB, 0x0A],
                            [0xC4, 0xE2, 0x69, 0x02, 0xCB, 0x0A],
                            [0xC4, 0xE0, 0x69, 0x02, 0xCB, 0x0A],
                            [0xC4, 0xE3, 0x6D, 0x02, 0xCB, 0x0A],
                            [0xC4, 0xE3, 0x69, 0x04, 0xCB, 0x0A],
                            [0x66, 0xC4, 0xE3, 0x69, 0x02, 0xCB, 0x0A],
                            [0xF2, 0xC4, 0xE3, 0x69, 0x02, 0xCB, 0x0A],
                            [0xF3, 0xC4, 0xE3, 0x69, 0x02, 0xCB, 0x0A],
                            [0x48, 0xC4, 0xE3, 0x69, 0x02, 0xCB, 0x0A]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors: S1 dwords 11111111 22222222
            # 33333333 44444444, S2 aaaaaaaa bbbbbbbb
            # cccccccc dddddddd; imm8 bit set takes S2 lane.
            cases = [
                (0x00, [0x11111111, 0x22222222, 0x33333333, 0x44444444]),
                (0x0F, [0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD]),
                (0x0A, [0x11111111, 0xBBBBBBBB, 0x33333333, 0xDDDDDDDD]),
                (0x05, [0xAAAAAAAA, 0x22222222, 0xCCCCCCCC, 0x44444444]),
                (0xFF, [0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD]),
                (0xF5, [0xAAAAAAAA, 0x22222222, 0xCCCCCCCC, 0x44444444]),
                (0x01, [0xAAAAAAAA, 0x22222222, 0x33333333, 0x44444444]),
                (0x08, [0x11111111, 0x22222222, 0x33333333, 0xDDDDDDDD]),
            ]
            for imm8, expect in cases:
                with self.subTest(mod=mod.__name__, imm8=imm8):
                    raw = [0xC4, 0xE3, 0x69, 0x02, 0xCB, imm8]
                    m = run(mod, raw, {2: S1, 3: S2})
                    self.assertEqual(m.xmm[1], packd(expect))
            with self.subTest(mod=mod.__name__, op="mem+16"):
                # vpblendd xmm7, xmm15, [rax+16], 0x05
                m = run(mod, [0xC4, 0xE3, 0x01, 0x02, 0x78, 0x10, 0x05],
                        {15: S1}, {0: 0x1000}, {0x1010: S2})
                self.assertEqual(m.xmm[7], packd(
                    [0xAAAAAAAA, 0x22222222, 0xCCCCCCCC, 0x44444444]))
            with self.subTest(mod=mod.__name__, op="mem-16"):
                m = run(mod, [0xC4, 0xE3, 0x69, 0x02, 0x48, 0xF0, 0x0A],
                        {2: S1}, {0: 0x1000}, {0x0FF0: S2})
                self.assertEqual(m.xmm[1], packd(
                    [0x11111111, 0xBBBBBBBB, 0x33333333, 0xDDDDDDDD]))
            with self.subTest(mod=mod.__name__, op="alias-dest-src1"):
                # vpblendd xmm2, xmm2, xmm3, 0x0a
                m = run(mod, [0xC4, 0xE3, 0x69, 0x02, 0xD3, 0x0A],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[2], packd(
                    [0x11111111, 0xBBBBBBBB, 0x33333333, 0xDDDDDDDD]))
            with self.subTest(mod=mod.__name__, op="alias-dest-src2"):
                # vpblendd xmm3, xmm2, xmm3, 0x05
                m = run(mod, [0xC4, 0xE3, 0x69, 0x02, 0xDB, 0x05],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[3], packd(
                    [0xAAAAAAAA, 0x22222222, 0xCCCCCCCC, 0x44444444]))
            with self.subTest(mod=mod.__name__, op="same-source"):
                # vpblendd xmm1, xmm2, xmm2, 0x0a
                m = run(mod, [0xC4, 0xE3, 0x69, 0x02, 0xCA, 0x0A],
                        {2: S1})
                self.assertEqual(m.xmm[1], S1)


if __name__ == "__main__":
    unittest.main()
