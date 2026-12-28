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


# {evex} vpsllw/vpslld/vpsllq xmm1, xmm2, xmm3 (objdump-verified;
# dest is ModRM reg, src is EVEX.vvvv in cc, count is r/m)
CASE_W = [0x62, 0xF1, 0x6D, 0x08, 0xF1, 0xCB]
CASE_D = [0x62, 0xF1, 0x6D, 0x08, 0xF2, 0xCB]
CASE_Q = [0x62, 0xF1, 0xED, 0x08, 0xF3, 0xCB]
CASE_W_W1 = [0x62, 0xF1, 0xED, 0x08, 0xF1, 0xCB]
# xmm11, xmm10, xmm12 (high registers)
HIGH_W = [0x62, 0x51, 0x2D, 0x08, 0xF1, 0xDC]
HIGH_D = [0x62, 0x51, 0x2D, 0x08, 0xF2, 0xDC]
HIGH_Q = [0x62, 0x51, 0xAD, 0x08, 0xF3, 0xDC]
# count mem: [rcx], [rcx+16] disp8=1 scaled, [rcx-16], [rcx+r8]
MEM_W = [0x62, 0xF1, 0x6D, 0x08, 0xF1, 0x09]
MEM_W16 = [0x62, 0xF1, 0x6D, 0x08, 0xF1, 0x49, 0x01]
MEM_D16 = [0x62, 0xF1, 0x6D, 0x08, 0xF2, 0x49, 0xFF]
SIB_Q = [0x62, 0xB1, 0xED, 0x08, 0xF3, 0x0C, 0x01]

# Native vectors (AVX512BW/F/VL execution), packed LE.
SRC_W = 0xABCD00007FFF00FF1234FFFF80010001
EXPECT_W5 = 0x79A00000FFE01FE04680FFE000200020
EXPECT_W15 = 0x80000000800080000000800080008000
SRC_D = 0x12345678FFFFFFFF8000000100000001
EXPECT_D5 = 0x468ACF00FFFFFFE00000002000000020
EXPECT_D31 = 0x00000000800000008000000080000000
SRC_Q = 0xFEDCBA98765432100000000000000001
EXPECT_Q5 = 0xDB97530ECA8642000000000000000020
EXPECT_Q63 = 0x8000000000000000
JUNK_HI = 0xFFFFFFFFFFFFFFFF0000000000000000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_W)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpsllw", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpslld", ("x", 1), ("x", 3), 2))
                row = dec(mod, CASE_Q)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsllq", ("x", 1), ("x", 3), 2))
                row = dec(mod, CASE_W_W1)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsllw", ("x", 1), ("x", 3), 2))
                for raw, op in ((HIGH_W, "vpsllw"), (HIGH_D, "vpslld"),
                                (HIGH_Q, "vpsllq")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_W)
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2, 6))
                row = dec(mod, MEM_W16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 1, None, 1, 16, False), 2, 7))
                row = dec(mod, MEM_D16)
                self.assertEqual((row.op, row.b, row.cc),
                                 ("vpslld", ("m", 1, None, 1, -16, False), 2))
                row = dec(mod, SIB_Q)
                self.assertEqual((row.op, row.b, row.cc),
                                 ("vpsllq", ("m", 1, 8, 1, 0, False), 2))
                # L'L=01/10 (ymm/zmm native-valid), L'L=11
                # (#UD), EVEX.b reg/mem (#UD, no broadcast),
                # z aaa=0 (#UD), writemask/z+mask (native
                # masked), R'=0 (dest xmm17), V'=0 (src
                # xmm18), X=0 reg (count xmm19), pp
                # none/F2/F3 (#UD), m-mmmm 0F38/0F3A (#UD),
                # F2 W=1 and F3 W=0 (#UD), opcode F0 (#UD),
                # legacy 66/REX before EVEX (#UD), VEX form
                for raw in ([0x62, 0xF1, 0x6D, 0x28, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x48, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x68, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xF1, 0x09],
                            [0x62, 0xF1, 0x6D, 0x88, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x09, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x89, 0xF1, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x08, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x00, 0xF1, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x08, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0xF1, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x08, 0xF1, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0xF1, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0xF1, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0xF2, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xF3, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xF0, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x08, 0xF1, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x08, 0xF1, 0xCB],
                            [0xC5, 0xED, 0xF1, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpsllw"):
                m = run(mod, CASE_W, {1: 0, 2: SRC_W, 3: 5})
                self.assertEqual(m.xmm[1], EXPECT_W5)
                self.assertEqual(m.xmm[2], SRC_W)
                m = run(mod, CASE_W_W1, {1: 0, 2: SRC_W, 3: 5 | JUNK_HI})
                self.assertEqual(m.xmm[1], EXPECT_W5)
                m = run(mod, CASE_W, {1: 0, 2: SRC_W, 3: 0})
                self.assertEqual(m.xmm[1], SRC_W)
                m = run(mod, CASE_W, {1: 0, 2: SRC_W, 3: 15})
                self.assertEqual(m.xmm[1], EXPECT_W15)
                for count in (16, (1 << 64) - 1):
                    m = run(mod, CASE_W, {1: SRC_W, 2: SRC_W, 3: count})
                    self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="vpslld"):
                m = run(mod, CASE_D, {1: 0, 2: SRC_D, 3: 5 | JUNK_HI})
                self.assertEqual(m.xmm[1], EXPECT_D5)
                m = run(mod, CASE_D, {1: 0, 2: SRC_D, 3: 31})
                self.assertEqual(m.xmm[1], EXPECT_D31)
                for count in (32, (1 << 64) - 1):
                    m = run(mod, CASE_D, {1: SRC_D, 2: SRC_D, 3: count})
                    self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="vpsllq"):
                m = run(mod, CASE_Q, {1: 0, 2: SRC_Q, 3: 5 | JUNK_HI})
                self.assertEqual(m.xmm[1], EXPECT_Q5)
                m = run(mod, CASE_Q, {1: 0, 2: SRC_Q, 3: 63})
                self.assertEqual(m.xmm[1], EXPECT_Q63)
                for count in (64, (1 << 64) - 1):
                    m = run(mod, CASE_Q, {1: SRC_Q, 2: SRC_Q, 3: count})
                    self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="high-mem-alias"):
                m = run(mod, HIGH_W, {11: 0, 10: SRC_W, 12: 15})
                self.assertEqual(m.xmm[11], EXPECT_W15)
                m = run(mod, HIGH_D, {11: 0, 10: SRC_D, 12: 31})
                self.assertEqual(m.xmm[11], EXPECT_D31)
                m = run(mod, HIGH_Q, {11: 0, 10: SRC_Q, 12: 63})
                self.assertEqual(m.xmm[11], EXPECT_Q63)
                # mem count: low 8 bytes only, junk above
                m = run(mod, MEM_W16, {1: 0, 2: SRC_W}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: 5 | JUNK_HI})
                self.assertEqual(m.xmm[1], EXPECT_W5)
                m = run(mod, MEM_D16, {1: 0, 2: SRC_D}, {1: 0x1010},
                        {0x1000: 5 | JUNK_HI})
                self.assertEqual(m.xmm[1], EXPECT_D5)
                m = run(mod, SIB_Q, {1: 0, 2: SRC_Q}, {1: 0x1000, 8: 16},
                        {0x1010: 5 | JUNK_HI})
                self.assertEqual(m.xmm[1], EXPECT_Q5)
                # dest xmm2 aliasing src xmm2 (vvvv=1101)
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0xF1, 0xD3],
                        {2: SRC_W, 3: 5})
                self.assertEqual(m.xmm[2], EXPECT_W5)
                # dest xmm3 aliasing count xmm3
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0xF1, 0xDB],
                        {2: SRC_W, 3: 5})
                self.assertEqual(m.xmm[3], EXPECT_W5)


if __name__ == "__main__":
    unittest.main()

