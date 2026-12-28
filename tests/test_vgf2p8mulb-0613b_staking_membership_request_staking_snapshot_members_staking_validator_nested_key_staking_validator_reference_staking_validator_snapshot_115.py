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


# vgf2p8mulb xmm1, xmm2, xmm3 (objdump-verified
# EVEX form; EVEX.NDS.128.66.0F38.W0 CF /r)
CASE = [0x62, 0xF2, 0x6D, 0x08, 0xCF, 0xCB]
# vgf2p8mulb xmm11, xmm10, xmm12 (high registers)
HIGH = [0x62, 0x52, 0x2D, 0x08, 0xCF, 0xDC]
# vgf2p8mulb xmm1, xmm2, [rcx] / [rcx+16] /
# [rcx-16] (disp8 scaled by 16)
MEM = [0x62, 0xF2, 0x6D, 0x08, 0xCF, 0x09]
MEM16 = [0x62, 0xF2, 0x6D, 0x08, 0xCF, 0x49, 0x01]
MEM_16 = [0x62, 0xF2, 0x6D, 0x08, 0xCF, 0x49, 0xFF]
# vgf2p8mulb xmm1, xmm2, [rcx+r8] (SIB index)
SIB = [0x62, 0xB2, 0x6D, 0x08, 0xCF, 0x0C, 0x01]

# Vectors (native-verified via intrinsic and
# EVEX byte execution): per byte lane the
# dest byte is the GF(2^8) product of the
# SRC and OTHER bytes (poly x^8+x^4+x^3+x+1;
# e.g. 0x57*0x83=0xc1, 0x02*0x80=0x1b,
# 0xff*0x02=0xe5, 0x00*0xff=0).
ACC = 0xFFFFFFFFFFFFFFFF0000000000000064
SRC = 0x8877665544332211CA53010003FF0257
OTHER = 0xF00FEEDDCCBBAA99478EABFF03028083
EXPECT = 0x65CB051CD619D3CA1051AB0005E51BC1


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vgf2p8mulb", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vgf2p8mulb", ("x", 11), ("x", 12), 10))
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
                # (native #UD, no broadcast,
                # unmodelled), z with aaa=0 (native
                # #UD), writemask aaa=1 and z+aaa=1
                # (native-valid masked), EVEX.V'=0,
                # EVEX.R'=0, EVEX.X=0 with mod=3
                # (xmm16-31), EVEX.W=0 (native #UD),
                # pp none/F3/F2, m-mmmm 0F/0F3A/00,
                # opcode CE and D0 in 0F38 (native #UD), reserved
                # EVEX bits, and legacy 66 prefix
                # or REX before EVEX
                for raw in ([0x62, 0xF2, 0x6D, 0x28, 0xCF, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x48, 0xCF, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x68, 0xCF, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0xCF, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0xCF, 0x09],
                            [0x62, 0xF2, 0x6D, 0x88, 0xCF, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0xCF, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x89, 0xCF, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0xCF, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0xCF, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0xCF, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0xCF, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0xCF, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0xCF, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0xCF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xCF, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0xCF, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0xCF, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0xCE, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0xD0, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x08, 0xCF, 0xCB],
                            [0x62, 0xFA, 0x6D, 0x08, 0xCF, 0xCB],
                            [0x62, 0xF2, 0x69, 0x08, 0xCF, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0xCF, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0xCF, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: ACC, 2: SRC, 3: OTHER})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC)
                self.assertEqual(m.xmm[3], OTHER)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: ACC, 10: SRC, 12: OTHER})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM16, {1: ACC, 2: SRC}, {1: 0x1000},
                        {0x1000: 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE,
                         0x1010: OTHER})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_16, {1: ACC, 2: SRC}, {1: 0x1010},
                        {0x1000: OTHER})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = first source (both
                # ACC), dest = second source
                # (other ACC), both
                # sources same register; inputs
                # read before dest is written
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0xCF, 0xD3],
                        {2: ACC, 3: OTHER})
                self.assertEqual(m.xmm[2],
                                 0x61728524B27DEB4A000000000000007C)
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0xCF, 0xDB],
                        {2: SRC, 3: ACC})
                self.assertEqual(m.xmm[3],
                                 0xDCCF59F86EA137960000000000000055)
                m = run(mod, [0x62, 0xF2, 0x65, 0x08, 0xCF, 0xCB],
                        {1: ACC, 3: OTHER})
                self.assertEqual(m.xmm[1],
                                 0x4655097B61A8B2C0BECEB31305049A9F)


if __name__ == "__main__":
    unittest.main()
