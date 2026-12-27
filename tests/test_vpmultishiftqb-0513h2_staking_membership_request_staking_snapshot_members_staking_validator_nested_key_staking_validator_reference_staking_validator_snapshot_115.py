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


# vpmultishiftqb xmm1, xmm2, xmm3
# (objdump-verified EVEX form;
# EVEX.NDS.128.66.0F38.W1 83 /r)
CASE = [0x62, 0xF2, 0xED, 0x08, 0x83, 0xCB]
# vpmultishiftqb xmm10, xmm11, xmm12
# (high registers)
HIGH = [0x62, 0x52, 0xA5, 0x08, 0x83, 0xD4]
# vpmultishiftqb xmm1, xmm2, [rcx] /
# [rcx+16] / [rcx-16] (disp8 scaled by 16)
MEM = [0x62, 0xF2, 0xED, 0x08, 0x83, 0x09]
MEM16 = [0x62, 0xF2, 0xED, 0x08, 0x83, 0x49, 0x01]
MEM_16 = [0x62, 0xF2, 0xED, 0x08, 0x83, 0x49, 0xFF]
# vpmultishiftqb xmm1, xmm2, [rcx+r8]
# (SIB index extension)
SIB = [0x62, 0xB2, 0xED, 0x08, 0x83, 0x0C, 0x01]

# Vectors (native-verified): first-source
# bytes are rotate counts 0,8,...,56 in
# qword 0 and 1,9,...,57 in qword 1;
# dest byte is the low byte of the
# corresponding second-source qword
# rotated right by the count (low 6 bits).
SRC = int.from_bytes(bytes(
    [0, 8, 16, 24, 32, 40, 48, 56,
     1, 9, 17, 25, 33, 41, 49, 57]), "little")
OTHER = 0x18171615141312110807060504030201
EXPECT = 0x8C0B8B0A8A0989080807060504030201
# Counts above 63 wrap modulo 64
# (64,65,127,128,255,63,62,61 in qword 0,
# zeros in qword 1; native-verified).
SRC2 = int.from_bytes(bytes(
    [64, 65, 127, 128, 255, 63, 62, 61] +
    [0] * 8), "little")
EXPECT2 = 0x11111111111111110804020201020001


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpmultishiftqb", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmultishiftqb", ("x", 10), ("x", 12), 11))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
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
                # (xmm16-31), EVEX.W=0 (native #UD),
                # pp none/F3/F2, m-mmmm 0F/0F3A/00,
                # opcode 82/84 (native #UD),
                # reserved EVEX bits, and a legacy
                # 66 prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0xED, 0x28, 0x83, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x83, 0xCB],
                            [0x62, 0xF2, 0xED, 0x68, 0x83, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x83, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x83, 0x09],
                            [0x62, 0xF2, 0xED, 0x88, 0x83, 0xCB],
                            [0x62, 0xF2, 0xED, 0x09, 0x83, 0xCB],
                            [0x62, 0xF2, 0xED, 0x89, 0x83, 0xCB],
                            [0x62, 0xF2, 0xED, 0x00, 0x83, 0xCB],
                            [0x62, 0xE2, 0xED, 0x08, 0x83, 0xCB],
                            [0x62, 0xB2, 0xED, 0x08, 0x83, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x83, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x08, 0x83, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x08, 0x83, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x08, 0x83, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x83, 0xCB],
                            [0x62, 0xF3, 0xED, 0x08, 0x83, 0xCB],
                            [0x62, 0xF0, 0xED, 0x08, 0x83, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x82, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x84, 0xCB],
                            [0x62, 0xF6, 0xED, 0x08, 0x83, 0xCB],
                            [0x62, 0xFA, 0xED, 0x08, 0x83, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x08, 0x83, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x08, 0x83, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x08, 0x83, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {2: SRC, 3: OTHER})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC)
                self.assertEqual(m.xmm[3], OTHER)
                m = run(mod, CASE, {2: SRC2, 3: OTHER})
                self.assertEqual(m.xmm[1], EXPECT2)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: SRC, 12: OTHER})
                self.assertEqual(m.xmm[10], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM16, {2: SRC}, {1: 0x1000},
                        {0x1000: 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE,
                         0x1010: OTHER})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_16, {2: SRC}, {1: 0x1010},
                        {0x1000: OTHER})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = first source, dest =
                # second source, both sources
                # the same register; inputs are
                # read before dest is written
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x83, 0xD3],
                        {2: SRC, 3: OTHER})
                self.assertEqual(m.xmm[2], EXPECT)
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x83, 0xDB],
                        {2: SRC, 3: OTHER})
                self.assertEqual(m.xmm[3], EXPECT)
                m = run(mod, [0x62, 0xF2, 0xE5, 0x08, 0x83, 0xCB],
                        {3: OTHER})
                self.assertEqual(m.xmm[1],
                                 0x142850A0418204090204081020408000)


if __name__ == "__main__":
    unittest.main()
