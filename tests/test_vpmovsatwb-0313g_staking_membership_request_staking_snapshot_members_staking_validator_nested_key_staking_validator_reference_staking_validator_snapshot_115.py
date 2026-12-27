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


# vpmovswb/vpmovuswb xmm1, xmm2 (objdump-verified EVEX)
CASE_SWB = [0x62, 0xF2, 0x7E, 0x08, 0x20, 0xD1]
CASE_USWB = [0x62, 0xF2, 0x7E, 0x08, 0x10, 0xD1]
# vpmovswb xmm11, xmm12 (high registers)
HIGH_SWB = [0x62, 0x52, 0x7E, 0x08, 0x20, 0xE3]
HIGH_USWB = [0x62, 0x52, 0x7E, 0x08, 0x10, 0xE3]

# Native vectors (AVX512BW/VL): 8 word lanes saturate to
# bytes in the low 64 bits, upper 64 bits zeroed.
# words 0,127,128,255,256,ffff,ff80,ff7f
SRC = 0xFF7FFF80FFFF010000FF0080007F0000
EXPECT_SWB = 0x8080FF7F7F7F7F00
EXPECT_USWB = 0xFFFFFFFFFF807F00
# words 7fff,8000,0064,ff9c,002a,ffd6,0100,feff
SRC2 = 0xFEFF0100FFD6002AFF9C006480007FFF
EXPECT_SWB2 = 0x807FD62A9C64807F
EXPECT_USWB2 = 0xFFFFFF2AFF64FFFF


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_SWB)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vpmovswb", ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, CASE_USWB)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovuswb", ("x", 1), ("x", 2)))
                row = dec(mod, HIGH_SWB)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovswb", ("x", 11), ("x", 12)))
                row = dec(mod, HIGH_USWB)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovuswb", ("x", 11), ("x", 12)))
                # Memory dest m64 (native-valid,
                # unmodelled, rejected explicitly); W=1,
                # vvvv != 1111, U=0, V'=0, EVEX.b, z aaa=0,
                # L'L=11, pp F2/none, m-mmmm 0F/0F3A, legacy
                # 66/REX before EVEX (all native #UD);
                # L'L=01/10, writemask, z+aaa, R'/X xmm16-31
                # forms (native-valid, unmodelled); pp=66
                # (vpmovsxbw) and opcodes 11/21
                # (vpmovusdb/vpmovsdb) are different
                # instructions
                for raw in ([0x62, 0xF2, 0x7E, 0x08, 0x20, 0x11],
                            [0x62, 0xF2, 0x7E, 0x08, 0x10, 0x11],
                            [0x62, 0xF2, 0x7E, 0x08, 0x20, 0x51, 0x01],
                            [0x62, 0xF2, 0xFE, 0x08, 0x20, 0xD1],
                            [0x62, 0xF2, 0x6E, 0x08, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7A, 0x08, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x00, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x68, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x08, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x08, 0x20, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x20, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x08, 0x20, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x20, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x28, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x48, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x09, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x89, 0x20, 0xD1],
                            [0x62, 0xE2, 0x7E, 0x08, 0x20, 0xD1],
                            [0x62, 0xB2, 0x7E, 0x08, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x11, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpmovswb"):
                m = run(mod, CASE_SWB, {1: (1 << 128) - 1, 2: SRC})
                self.assertEqual(m.xmm[1], EXPECT_SWB)
                self.assertEqual(m.xmm[2], SRC)
                m = run(mod, CASE_SWB, {1: (1 << 128) - 1, 2: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_SWB2)
            with self.subTest(mod=mod.__name__, op="vpmovuswb"):
                m = run(mod, CASE_USWB, {1: (1 << 128) - 1, 2: SRC})
                self.assertEqual(m.xmm[1], EXPECT_USWB)
                m = run(mod, CASE_USWB, {1: (1 << 128) - 1, 2: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_USWB2)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_SWB, {11: 0, 12: SRC})
                self.assertEqual(m.xmm[11], EXPECT_SWB)
                m = run(mod, HIGH_USWB, {11: 0, 12: SRC})
                self.assertEqual(m.xmm[11], EXPECT_USWB)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpmovswb xmm2, xmm2
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x20, 0xD2],
                        {2: SRC})
                self.assertEqual(m.xmm[2], EXPECT_SWB)


if __name__ == "__main__":
    unittest.main()
