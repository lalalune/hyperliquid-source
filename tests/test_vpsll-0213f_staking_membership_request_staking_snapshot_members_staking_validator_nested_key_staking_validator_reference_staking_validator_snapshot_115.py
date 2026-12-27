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


# {evex} vpsllw/vpslld/vpsllq xmm1, xmm2, imm8 (objdump-verified;
# dest is EVEX.vvvv inverted, ModRM reg is the /6 extension)
CASE_W = [0x62, 0xF1, 0x75, 0x08, 0x71, 0xF2, 0x05]
CASE_D = [0x62, 0xF1, 0x75, 0x08, 0x72, 0xF2, 0x05]
CASE_Q = [0x62, 0xF1, 0xF5, 0x08, 0x73, 0xF2, 0x05]
CASE_W_W1 = [0x62, 0xF1, 0xF5, 0x08, 0x71, 0xF2, 0x05]
# vvvv=1111 is dest xmm0; R=0 and R'=0 are ignored (native)
DEST0_W = [0x62, 0xF1, 0x7D, 0x08, 0x71, 0xF2, 0x05]
R0_W = [0x62, 0x71, 0x75, 0x08, 0x71, 0xF2, 0x05]
RP0_W = [0x62, 0xE1, 0x75, 0x08, 0x71, 0xF2, 0x05]
# xmm11, xmm12, 15/31/63 (high registers)
HIGH_W = [0x62, 0xD1, 0x25, 0x08, 0x71, 0xF4, 0x0F]
HIGH_D = [0x62, 0xD1, 0x25, 0x08, 0x72, 0xF4, 0x1F]
HIGH_Q = [0x62, 0xD1, 0xA5, 0x08, 0x73, 0xF4, 0x3F]
# mem: [rcx], [rcx+16] disp8=1 scaled, [rcx-16], [rcx+r8]; imm8 last
MEM_W = [0x62, 0xF1, 0x75, 0x08, 0x71, 0x31, 0x05]
MEM_W16 = [0x62, 0xF1, 0x75, 0x08, 0x71, 0x71, 0x01, 0x05]
MEM_D16 = [0x62, 0xF1, 0x75, 0x08, 0x72, 0x71, 0xFF, 0x05]
SIB_Q = [0x62, 0xB1, 0xF5, 0x08, 0x73, 0x34, 0x01, 0x05]

# Native vectors (AVX512BW/F/VL execution), packed LE.
SRC_W = 0xABCD00007FFF00FF1234FFFF80010001
EXPECT_W5 = 0x79A00000FFE01FE04680FFE000200020
EXPECT_W15 = 0x80000000800080000000800080008000
SRC_D = 0x12345678FFFFFFFF8000000100000001
EXPECT_D5 = 0x468ACF00FFFFFFE00000002000000020
EXPECT_D31 = 0x800000008000000080000000
SRC_Q = 0xFEDCBA98765432100000000000000001
EXPECT_Q5 = 0xDB97530ECA8642000000000000000020
EXPECT_Q63 = 0x8000000000000000


def with_imm(raw, imm):
    return raw[:-1] + [imm]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_W)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpsllw", ("x", 1), ("x", 2), 5, 7, 16))
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpslld", ("x", 1), ("x", 2), 5))
                row = dec(mod, CASE_Q)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsllq", ("x", 1), ("x", 2), 5))
                for raw in (CASE_W_W1, R0_W, RP0_W):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     ("vpsllw", ("x", 1), ("x", 2), 5))
                row = dec(mod, DEST0_W)
                self.assertEqual((row.op, row.a, row.b), ("vpsllw", ("x", 0), ("x", 2)))
                for raw, op, imm in ((HIGH_W, "vpsllw", 15), (HIGH_D, "vpslld", 31),
                                     (HIGH_Q, "vpsllq", 63)):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 11), ("x", 12), imm))
                row = dec(mod, MEM_W)
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 5, 7))
                row = dec(mod, MEM_W16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 1, None, 1, 16, False), 5, 8))
                row = dec(mod, MEM_D16)
                self.assertEqual((row.op, row.b, row.cc),
                                 ("vpslld", ("m", 1, None, 1, -16, False), 5))
                row = dec(mod, SIB_Q)
                self.assertEqual((row.op, row.b, row.cc),
                                 ("vpsllq", ("m", 1, 8, 1, 0, False), 5))
                # L'L=01/10 (ymm/zmm native-valid), L'L=11
                # (#UD), EVEX.b reg/mem (#UD, no broadcast),
                # z aaa=0 (#UD), writemask/z+mask (native
                # masked), V'=0 (dest xmm17), X=0 reg (src
                # xmm18), pp none/F2/F3 (#UD), m-mmmm 0F38
                # (#UD) and 0F3A (different instruction),
                # 72 W=1 and 73 W=0 (#UD), /4 and /2 (other
                # shifts), /7 (#UD), opcode 70 (#UD),
                # legacy 66/REX before EVEX (#UD), VEX form
                for raw in ([0x62, 0xF1, 0x75, 0x28, 0x71, 0xF2, 5],
                            [0x62, 0xF1, 0x75, 0x48, 0x71, 0xF2, 5],
                            [0x62, 0xF1, 0x75, 0x68, 0x71, 0xF2, 5],
                            [0x62, 0xF1, 0x75, 0x18, 0x71, 0xF2, 5],
                            [0x62, 0xF1, 0x75, 0x18, 0x71, 0x31, 5],
                            [0x62, 0xF1, 0x75, 0x88, 0x71, 0xF2, 5],
                            [0x62, 0xF1, 0x75, 0x09, 0x71, 0xF2, 5],
                            [0x62, 0xF1, 0x75, 0x89, 0x71, 0xF2, 5],
                            [0x62, 0xF1, 0x75, 0x00, 0x71, 0xF2, 5],
                            [0x62, 0xB1, 0x75, 0x08, 0x71, 0xF2, 5],
                            [0x62, 0xF1, 0x74, 0x08, 0x71, 0xF2, 5],
                            [0x62, 0xF1, 0x76, 0x08, 0x71, 0xF2, 5],
                            [0x62, 0xF1, 0x77, 0x08, 0x71, 0xF2, 5],
                            [0x62, 0xF2, 0x75, 0x08, 0x71, 0xF2, 5],
                            [0x62, 0xF3, 0x75, 0x08, 0x71, 0xF2, 5],
                            [0x62, 0xF1, 0xF5, 0x08, 0x72, 0xF2, 5],
                            [0x62, 0xF1, 0x75, 0x08, 0x73, 0xF2, 5],
                            [0x62, 0xF1, 0x75, 0x08, 0x71, 0xE2, 5],
                            [0x62, 0xF1, 0x75, 0x08, 0x71, 0xD2, 5],
                            [0x62, 0xF1, 0x75, 0x08, 0x71, 0xFA, 5],
                            [0x62, 0xF1, 0x75, 0x08, 0x70, 0xF2, 5],
                            [0x66, 0x62, 0xF1, 0x75, 0x08, 0x71, 0xF2, 5],
                            [0x48, 0x62, 0xF1, 0x75, 0x08, 0x71, 0xF2, 5],
                            [0xC5, 0xF1, 0x71, 0xF2, 5]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpsllw"):
                m = run(mod, CASE_W, {1: 0, 2: SRC_W})
                self.assertEqual(m.xmm[1], EXPECT_W5)
                self.assertEqual(m.xmm[2], SRC_W)
                m = run(mod, CASE_W_W1, {1: 0, 2: SRC_W})
                self.assertEqual(m.xmm[1], EXPECT_W5)
                m = run(mod, with_imm(CASE_W, 0), {1: 0, 2: SRC_W})
                self.assertEqual(m.xmm[1], SRC_W)
                m = run(mod, with_imm(CASE_W, 15), {1: 0, 2: SRC_W})
                self.assertEqual(m.xmm[1], EXPECT_W15)
                for imm in (16, 255):
                    m = run(mod, with_imm(CASE_W, imm), {1: SRC_W, 2: SRC_W})
                    self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="vpslld"):
                m = run(mod, CASE_D, {1: 0, 2: SRC_D})
                self.assertEqual(m.xmm[1], EXPECT_D5)
                m = run(mod, with_imm(CASE_D, 31), {1: 0, 2: SRC_D})
                self.assertEqual(m.xmm[1], EXPECT_D31)
                for imm in (32, 255):
                    m = run(mod, with_imm(CASE_D, imm), {1: SRC_D, 2: SRC_D})
                    self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="vpsllq"):
                m = run(mod, CASE_Q, {1: 0, 2: SRC_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q5)
                m = run(mod, with_imm(CASE_Q, 63), {1: 0, 2: SRC_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q63)
                for imm in (64, 255):
                    m = run(mod, with_imm(CASE_Q, imm), {1: SRC_Q, 2: SRC_Q})
                    self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="high-mem-alias"):
                m = run(mod, HIGH_W, {11: 0, 12: SRC_W})
                self.assertEqual(m.xmm[11], EXPECT_W15)
                m = run(mod, HIGH_D, {11: 0, 12: SRC_D})
                self.assertEqual(m.xmm[11], EXPECT_D31)
                m = run(mod, HIGH_Q, {11: 0, 12: SRC_Q})
                self.assertEqual(m.xmm[11], EXPECT_Q63)
                m = run(mod, MEM_W16, {1: 0}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: SRC_W})
                self.assertEqual(m.xmm[1], EXPECT_W5)
                m = run(mod, MEM_D16, {1: 0}, {1: 0x1010}, {0x1000: SRC_D})
                self.assertEqual(m.xmm[1], EXPECT_D5)
                m = run(mod, SIB_Q, {1: 0}, {1: 0x1000, 8: 16},
                        {0x1010: SRC_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q5)
                # dest xmm2 aliasing src xmm2 (vvvv=1101)
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0x71, 0xF2, 5],
                        {2: SRC_W})
                self.assertEqual(m.xmm[2], EXPECT_W5)
                m = run(mod, DEST0_W, {0: 0, 2: SRC_W})
                self.assertEqual(m.xmm[0], EXPECT_W5)


if __name__ == "__main__":
    unittest.main()
