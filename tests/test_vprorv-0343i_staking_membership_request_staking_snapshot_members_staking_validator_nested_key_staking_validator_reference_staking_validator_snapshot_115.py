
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


# {evex} vprorvd/vprorvq xmm1, xmm2, xmm3 (objdump-verified;
# dest is ModRM reg, src is EVEX.vvvv in cc, counts are r/m;
# EVEX.W=0 dword, EVEX.W=1 qword, opcode 66 0F38 14)
CASE_D = [0x62, 0xF2, 0x6D, 0x08, 0x14, 0xCB]
CASE_Q = [0x62, 0xF2, 0xED, 0x08, 0x14, 0xCB]
# xmm11, xmm10, xmm12 (high registers)
HIGH_D = [0x62, 0x52, 0x2D, 0x08, 0x14, 0xDC]
HIGH_Q = [0x62, 0x52, 0xAD, 0x08, 0x14, 0xDC]
# counts mem: [rcx], [rcx+16] disp8=1 scaled, [rcx-16], [rcx+r8]
MEM_D = [0x62, 0xF2, 0x6D, 0x08, 0x14, 0x09]
MEM_Q16 = [0x62, 0xF2, 0xED, 0x08, 0x14, 0x49, 0x01]
MEM_D16 = [0x62, 0xF2, 0x6D, 0x08, 0x14, 0x49, 0xFF]
SIB_Q = [0x62, 0xB2, 0xED, 0x08, 0x14, 0x0C, 0x01]

# Native vectors (AVX512F/VL execution), packed LE.
SRC_D = 0x12345678FFFFFFFF8000000100000001
COUNT_D = 0x000000050000001F0000000100000000
EXPECT_D = 0xC091A2B3FFFFFFFFC000000000000001
COUNT_D_BIG = 0x00000025FFFFFFFF0000002100000020
SRC_Q = 0xFEDCBA98765432100000000000000001
COUNT_Q = 0x0000000000000005000000000000003F
EXPECT_Q = 0x87F6E5D4C3B2A1900000000000000002
COUNT_Q_BIG = 0xFFFFFFFFFFFFFFFF0000000000000040
COUNT_Q_65 = 0x00000000000000410000000000000000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vprorvd", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_Q)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vprorvq", ("x", 1), ("x", 3), 2))
                for raw, op in ((HIGH_D, "vprorvd"),
                                (HIGH_Q, "vprorvq")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_D)
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2, 6))
                row = dec(mod, MEM_Q16)
                self.assertEqual((row.op, row.b, row.cc, row.size),
                                 ("vprorvq", ("m", 1, None, 1, 16, False), 2, 7))
                row = dec(mod, MEM_D16)
                self.assertEqual((row.op, row.b, row.cc),
                                 ("vprorvd", ("m", 1, None, 1, -16, False), 2))
                row = dec(mod, SIB_Q)
                self.assertEqual((row.op, row.b, row.cc),
                                 ("vprorvq", ("m", 1, 8, 1, 0, False), 2))
                # L'L=01/10 (ymm/zmm native-valid), L'L=11
                # (#UD), EVEX.b register (#UD), EVEX.b
                # memory (native-valid broadcast, both
                # widths), z aaa=0 (#UD), writemask/z+mask
                # (native masked), R'=0 (dest xmm17),
                # V'=0 (src xmm18), X=0 reg (count xmm19),
                # pp none/F2/F3 (#UD), m-mmmm 0F/0F3A (#UD),
                # opcode 13 (#UD) and 15 (VPROLVD/Q
                # native-valid), legacy 66/REX
                # before EVEX (#UD), VEX forms (#UD)
                for raw in ([0x62, 0xF2, 0x6D, 0x28, 0x14, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x48, 0x14, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x68, 0x14, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x14, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x14, 0x09],
                            [0x62, 0xF2, 0xED, 0x18, 0x14, 0x09],
                            [0x62, 0xF2, 0x6D, 0x88, 0x14, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0x14, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x89, 0x14, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x14, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x14, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x14, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x14, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x14, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x14, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x14, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x14, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x13, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x15, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x15, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x14, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x14, 0xCB],
                            [0xC4, 0xE2, 0x69, 0x14, 0xCB],
                            [0xC4, 0xE2, 0xE9, 0x14, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vprorvd"):
                m = run(mod, CASE_D, {1: 0, 2: SRC_D, 3: COUNT_D})
                self.assertEqual(m.xmm[1], EXPECT_D)
                self.assertEqual(m.xmm[2], SRC_D)
                # counts 32, 33, 2^32-1, 37 masked
                # modulo 32 to 0, 1, 31, 5 natively,
                # giving the same result as COUNT_D
                m = run(mod, CASE_D, {1: SRC_D, 2: SRC_D,
                                      3: COUNT_D_BIG})
                self.assertEqual(m.xmm[1], EXPECT_D)
            with self.subTest(mod=mod.__name__, op="vprorvq"):
                m = run(mod, CASE_Q, {1: 0, 2: SRC_Q, 3: COUNT_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q)
                # counts 64 and 2^64-1 masked modulo
                # 64 to 0 and 63 natively
                m = run(mod, CASE_Q, {1: SRC_Q, 2: SRC_Q,
                                      3: COUNT_Q_BIG})
                self.assertEqual(m.xmm[1],
                                 0xFDB97530ECA864210000000000000001)
                # count 0 keeps low lane, 65 rotates
                # high lane right by 1 (masked)
                m = run(mod, CASE_Q, {1: 0, 2: SRC_Q,
                                      3: COUNT_Q_65})
                self.assertEqual(m.xmm[1],
                                 0x7F6E5D4C3B2A19080000000000000001)
            with self.subTest(mod=mod.__name__, op="high-mem-alias"):
                m = run(mod, HIGH_D, {11: 0, 10: SRC_D, 12: COUNT_D})
                self.assertEqual(m.xmm[11], EXPECT_D)
                m = run(mod, HIGH_Q, {11: 0, 10: SRC_Q, 12: COUNT_Q})
                self.assertEqual(m.xmm[11], EXPECT_Q)
                m = run(mod, MEM_Q16, {1: 0, 2: SRC_Q}, {1: 0x1000},
                        {0x1000: COUNT_D_BIG, 0x1010: COUNT_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q)
                m = run(mod, MEM_D16, {1: 0, 2: SRC_D}, {1: 0x1010},
                        {0x1000: COUNT_D})
                self.assertEqual(m.xmm[1], EXPECT_D)
                m = run(mod, SIB_Q, {1: 0, 2: SRC_Q},
                        {1: 0x1000, 8: 16}, {0x1010: COUNT_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q)
                # dest xmm2 aliasing src xmm2 (vvvv=1101)
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x14, 0xD3],
                        {2: SRC_D, 3: COUNT_D})
                self.assertEqual(m.xmm[2], EXPECT_D)
                # dest xmm3 aliasing counts xmm3
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x14, 0xDB],
                        {2: SRC_Q, 3: COUNT_Q})
                self.assertEqual(m.xmm[3], EXPECT_Q)


if __name__ == "__main__":
    unittest.main()

