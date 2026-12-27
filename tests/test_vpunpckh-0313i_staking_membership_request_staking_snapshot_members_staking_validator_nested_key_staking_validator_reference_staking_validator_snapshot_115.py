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


# vpunpckhbw/hwd/hdq xmm1, xmm2, xmm3 (objdump-verified EVEX)
CASE_B = [0x62, 0xF1, 0x6D, 0x08, 0x68, 0xCB]
CASE_W = [0x62, 0xF1, 0x6D, 0x08, 0x69, 0xCB]
CASE_D = [0x62, 0xF1, 0x6D, 0x08, 0x6A, 0xCB]
# EVEX.W=1 ignored for 68/69 (native), #UD for 6A (below)
CASE_B_W1 = [0x62, 0xF1, 0xED, 0x08, 0x68, 0xCB]
CASE_W_W1 = [0x62, 0xF1, 0xED, 0x08, 0x69, 0xCB]
# vpunpckhbw/hwd/hdq xmm11, xmm10, xmm12 (high registers)
HIGH_B = [0x62, 0x51, 0x2D, 0x08, 0x68, 0xDC]
HIGH_W = [0x62, 0x51, 0x2D, 0x08, 0x69, 0xDC]
HIGH_D = [0x62, 0x51, 0x2D, 0x08, 0x6A, 0xDC]
# vpunpckhbw xmm1, xmm2, [rcx] / [rcx+16] (disp8 scaled by 16)
MEM_B = [0x62, 0xF1, 0x6D, 0x08, 0x68, 0x09]
MEM_B16 = [0x62, 0xF1, 0x6D, 0x08, 0x68, 0x49, 0x01]
# vpunpckhdq xmm1, xmm2, [rcx-16]
MEM_D16 = [0x62, 0xF1, 0x6D, 0x08, 0x6A, 0x49, 0xFF]
# vpunpckhwd xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB_W = [0x62, 0xB1, 0x6D, 0x08, 0x69, 0x0C, 0x01]

# Native vectors (AVX512BW/VL): src1 bytes A0..AF and src2
# bytes B0..BF; hbw interleaves the high 8 bytes, hwd the
# high 4 words, hdq the high 2 dwords, src1 lane first.
SRC1 = 0xAFAEADACABAAA9A8A7A6A5A4A3A2A1A0
SRC2 = 0xBFBEBDBCBBBAB9B8B7B6B5B4B3B2B1B0
EXPECT_B = 0xBFAFBEAEBDADBCACBBABBAAAB9A9B8A8
EXPECT_W = 0xBFBEAFAEBDBCADACBBBAABAAB9B8A9A8
EXPECT_D = 0xBFBEBDBCAFAEADACBBBAB9B8ABAAA9A8


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_B)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpunpckhbw", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_W)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpunpckhwd", ("x", 1), ("x", 3), 2))
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpunpckhdq", ("x", 1), ("x", 3), 2))
                for raw, op in ((CASE_B_W1, "vpunpckhbw"),
                                (CASE_W_W1, "vpunpckhwd")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 1), ("x", 3), 2))
                for raw, op in ((HIGH_B, "vpunpckhbw"),
                                (HIGH_W, "vpunpckhwd"),
                                (HIGH_D, "vpunpckhdq")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_B)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM_B16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_D16)
                self.assertEqual((row.op, row.b),
                                 ("vpunpckhdq", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_W)
                self.assertEqual((row.op, row.b),
                                 ("vpunpckhwd", ("m", 1, 8, 1, 0, False)))
                # EVEX.W=1 with 6A, EVEX.b register and
                # 68/69-memory, z aaa=0, L'L=11, pp
                # none/F2/F3, m-mmmm 0F38/0F3A, legacy
                # 66/REX before EVEX (all native #UD);
                # EVEX.b 6A-memory dword broadcast,
                # L'L=01/10, writemask, z+aaa, V'/R'/X
                # xmm16-31 forms, VEX form (native-valid,
                # unmodelled); opcode 6B (VPACKSSDW,
                # different instruction)
                for raw in ([0x62, 0xF1, 0xED, 0x08, 0x6A, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0x68, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0x68, 0x09],
                            [0x62, 0xF1, 0x6D, 0x18, 0x69, 0x09],
                            [0x62, 0xF1, 0x6D, 0x18, 0x6A, 0x09],
                            [0x62, 0xF1, 0x6D, 0x88, 0x68, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x68, 0x68, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0x68, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x08, 0x69, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0x6A, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x68, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x68, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x08, 0x68, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x08, 0x6A, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x28, 0x68, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x48, 0x69, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x09, 0x68, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x89, 0x6A, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x00, 0x68, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x08, 0x69, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x08, 0x6A, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x6B, 0xCB],
                            [0xC5, 0xE9, 0x68, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpunpckhbw"):
                m = run(mod, CASE_B, {1: 0, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_B)
                self.assertEqual(m.xmm[2], SRC1)
                self.assertEqual(m.xmm[3], SRC2)
                m = run(mod, CASE_B_W1, {1: 0, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_B)
            with self.subTest(mod=mod.__name__, op="vpunpckhwd"):
                m = run(mod, CASE_W, {1: 0, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_W)
                m = run(mod, CASE_W_W1, {1: 0, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_W)
            with self.subTest(mod=mod.__name__, op="vpunpckhdq"):
                m = run(mod, CASE_D, {1: 0, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_D)
            with self.subTest(mod=mod.__name__, op="high"):
                for raw, expect in ((HIGH_B, EXPECT_B), (HIGH_W, EXPECT_W),
                                    (HIGH_D, EXPECT_D)):
                    m = run(mod, raw, {11: 0, 10: SRC1, 12: SRC2})
                    self.assertEqual(m.xmm[11], expect)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM_B16, {1: 0, 2: SRC1}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_B)
                m = run(mod, MEM_D16, {1: 0, 2: SRC1}, {1: 0x1010},
                        {0x1000: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_D)
                m = run(mod, SIB_W, {1: 0, 2: SRC1}, {1: 0x1000, 8: 16},
                        {0x1010: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_W)
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0x68, 0xD3],
                        {2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[2], EXPECT_B)
                m = run(mod, CASE_D, {1: SRC1, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_D)


if __name__ == "__main__":
    unittest.main()
