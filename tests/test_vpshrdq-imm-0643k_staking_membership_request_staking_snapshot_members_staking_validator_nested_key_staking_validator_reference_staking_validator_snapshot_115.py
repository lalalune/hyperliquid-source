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


# vpshrdq xmm1, xmm2, xmm3, 4 (objdump-verified
# EVEX form; EVEX.128.66.0F3A.W1 73 /r ib)
CASE = [0x62, 0xF3, 0xED, 0x08, 0x73, 0xCB, 0x04]
# vpshrdq xmm11, xmm10, xmm12, 63 (high registers)
HIGH = [0x62, 0x53, 0xAD, 0x08, 0x73, 0xDC, 0x3F]
# vpshrdq xmm1, xmm2, [rcx] / [rcx+16] /
# [rcx-16], 4 (disp8 scaled by 16)
MEM = [0x62, 0xF3, 0xED, 0x08, 0x73, 0x09, 0x04]
MEM16 = [0x62, 0xF3, 0xED, 0x08, 0x73, 0x49, 0x01, 0x04]
MEM_16 = [0x62, 0xF3, 0xED, 0x08, 0x73, 0x49, 0xFF, 0x04]
# vpshrdq xmm1, xmm2, [rcx+r8], 4 (SIB index)
SIB = [0x62, 0xB3, 0xED, 0x08, 0x73, 0x0C, 0x01, 0x04]

# Vectors (native-verified via intrinsic and
# EVEX byte execution): source qwords
# 0123456789abcdef/5555555555555555 shifted
# right by imm8, high bits filled from fill
# qwords 8000000000000001/0f0f0f0f0f0f0f0f.
# imm8=4, imm8=63, imm8=64 masks to 0 and
# imm8=255 masks to 63 (only imm8 & 63 counts).
SRC = 0x55555555555555550123456789ABCDEF
FILL = 0x0F0F0F0F0F0F0F0F8000000000000001
EXPECT4 = 0xF55555555555555510123456789ABCDE
EXPECT63 = 0x1E1E1E1E1E1E1E1E0000000000000002


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpshrdq", ("x", 1), ("x", 3),
                                  2 | 4 << 4, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpshrdq", ("x", 11), ("x", 12),
                                  10 | 63 << 4))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False),
                                  2 | 4 << 4))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 8))
                row = dec(mod, MEM_16)
                self.assertEqual(row.b, ("m", 1, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (ymm/zmm, native-valid)
                # and L'L=11 (native #UD), EVEX.b
                # register (native #UD) and memory
                # (native-valid m64 broadcast,
                # unmodelled), z with aaa=0 (native
                # #UD), writemask aaa=1 and z+aaa=1
                # (native-valid masked), EVEX.V'=0,
                # EVEX.R'=0, EVEX.X=0 with mod=3
                # (xmm16-31), EVEX.W=0 (vpshrdd),
                # pp none/F3/F2, m-mmmm 0F/0F38/00
                # (0F38 is vpshrdvq), opcode 70
                # with W=0 (native #UD), opcode 70
                # with W=1 (vpshldw), opcode 72
                # with W=0 (native #UD) and
                # W=1 (vpshrdw), opcode 71
                # with W=1 (vpshldq) and W=0
                # (vpshldd),
                # reserved EVEX bits, and legacy 66
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF3, 0xED, 0x28, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x48, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x68, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x18, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x18, 0x73, 0x09, 0x04],
                            [0x62, 0xF3, 0xED, 0x88, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x09, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x89, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x00, 0x73, 0xCB, 0x04],
                            [0x62, 0xE3, 0xED, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xB3, 0xED, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0xEC, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0xEE, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0xEF, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF1, 0xED, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF2, 0xED, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF0, 0xED, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF7, 0xED, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xFB, 0xED, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0xE9, 0x08, 0x73, 0xCB, 0x04],
                            [0x66, 0x62, 0xF3, 0xED, 0x08, 0x73, 0xCB, 0x04],
                            [0x48, 0x62, 0xF3, 0xED, 0x08, 0x73, 0xCB, 0x04]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: (1 << 128) - 1, 2: SRC, 3: FILL})
                self.assertEqual(m.xmm[1], EXPECT4)
                self.assertEqual(m.xmm[2], SRC)
                self.assertEqual(m.xmm[3], FILL)
            with self.subTest(mod=mod.__name__, op="imm-edges"):
                for imm, expect in ((0, SRC), (63, EXPECT63),
                                    (64, SRC), (255, EXPECT63)):
                    m = run(mod, CASE[:-1] + [imm],
                            {2: SRC, 3: FILL})
                    self.assertEqual(m.xmm[1], expect)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: (1 << 128) - 1, 10: SRC, 12: FILL})
                self.assertEqual(m.xmm[11], EXPECT63)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM16, {2: SRC}, {1: 0x1000},
                        {0x1000: 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE,
                         0x1010: FILL})
                self.assertEqual(m.xmm[1], EXPECT4)
                m = run(mod, MEM_16, {2: SRC}, {1: 0x1010},
                        {0x1000: FILL})
                self.assertEqual(m.xmm[1], EXPECT4)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = source, dest = fill,
                # source = fill; inputs read
                # before dest is written
                m = run(mod, [0x62, 0xF3, 0xED, 0x08, 0x73, 0xD3, 0x04],
                        {2: SRC, 3: FILL})
                self.assertEqual(m.xmm[2], EXPECT4)
                m = run(mod, [0x62, 0xF3, 0xED, 0x08, 0x73, 0xDB, 0x04],
                        {2: SRC, 3: FILL})
                self.assertEqual(m.xmm[3], EXPECT4)
                m = run(mod, [0x62, 0xF3, 0xE5, 0x08, 0x73, 0xCB, 0x04],
                        {3: FILL})
                self.assertEqual(m.xmm[1],
                                 0xF0F0F0F0F0F0F0F01800000000000000)


if __name__ == "__main__":
    unittest.main()
