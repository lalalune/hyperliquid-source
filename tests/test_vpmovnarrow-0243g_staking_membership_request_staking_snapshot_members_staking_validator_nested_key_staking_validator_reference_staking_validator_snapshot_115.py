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


# vpmovwb/vpmovdb/vpmovqb xmm1, xmm2 (objdump-verified EVEX)
CASE_WB = [0x62, 0xF2, 0x7E, 0x08, 0x30, 0xD1]
CASE_DB = [0x62, 0xF2, 0x7E, 0x08, 0x31, 0xD1]
CASE_QB = [0x62, 0xF2, 0x7E, 0x08, 0x32, 0xD1]
# vpmovwb xmm11, xmm12 (high registers)
HIGH_WB = [0x62, 0x52, 0x7E, 0x08, 0x30, 0xE3]

# Native vectors (AVX512BW/VL): low byte of each lane packs
# into the low dest bytes, higher dest bytes zeroed.
# words 1234,00ff,ff00,abcd,0001,7f80,8001,ffff -> 34,ff,00,cd,01,80,01,ff
SRC_WB = 0xFFFF80017F800001ABCDFF0000FF1234
EXPECT_WB = 0xFF018001CD00FF34
# dwords 12345678,000000ff,ffffff00,abcdef01 -> 78,ff,00,01
SRC_DB = 0xABCDEF01FFFFFF00000000FF12345678
EXPECT_DB = 0x0100FF78
# qwords 123456789abcdef0,00000000000000ab -> f0,ab
SRC_QB = 0x00AB123456789ABCDEF0
EXPECT_QB = 0xABF0


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_WB)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vpmovwb", ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, CASE_DB)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovdb", ("x", 1), ("x", 2)))
                row = dec(mod, CASE_QB)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovqb", ("x", 1), ("x", 2)))
                row = dec(mod, HIGH_WB)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovwb", ("x", 11), ("x", 12)))
                # Memory dest m64/m32/m16 (native-valid,
                # unmodelled, rejected explicitly); W=1,
                # vvvv != 1111, U=0, V'=0, EVEX.b, z aaa=0,
                # L'L=11, pp F2/none, m-mmmm 0F/0F3A, legacy
                # 66/REX before EVEX (all native #UD);
                # L'L=01/10, writemask, z+aaa, R'/X xmm16-31
                # forms (native-valid, unmodelled); pp=66
                # (vpmovzxbw) and opcode 33 (vpmovdw) are
                # different instructions
                for raw in ([0x62, 0xF2, 0x7E, 0x08, 0x30, 0x11],
                            [0x62, 0xF2, 0x7E, 0x08, 0x31, 0x11],
                            [0x62, 0xF2, 0x7E, 0x08, 0x32, 0x11],
                            [0x62, 0xF2, 0x7E, 0x08, 0x30, 0x51, 0x01],
                            [0x62, 0xF2, 0xFE, 0x08, 0x30, 0xD1],
                            [0x62, 0xF2, 0x6E, 0x08, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7A, 0x08, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x00, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x68, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x08, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x08, 0x30, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x30, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x08, 0x30, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x30, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x28, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x48, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x09, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x89, 0x30, 0xD1],
                            [0x62, 0xE2, 0x7E, 0x08, 0x30, 0xD1],
                            [0x62, 0xB2, 0x7E, 0x08, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x33, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpmovwb"):
                m = run(mod, CASE_WB, {1: (1 << 128) - 1, 2: SRC_WB})
                self.assertEqual(m.xmm[1], EXPECT_WB)
                self.assertEqual(m.xmm[2], SRC_WB)
            with self.subTest(mod=mod.__name__, op="vpmovdb"):
                m = run(mod, CASE_DB, {1: (1 << 128) - 1, 2: SRC_DB})
                self.assertEqual(m.xmm[1], EXPECT_DB)
            with self.subTest(mod=mod.__name__, op="vpmovqb"):
                m = run(mod, CASE_QB, {1: (1 << 128) - 1, 2: SRC_QB})
                self.assertEqual(m.xmm[1], EXPECT_QB)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_WB, {11: 0, 12: SRC_WB})
                self.assertEqual(m.xmm[11], EXPECT_WB)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpmovwb xmm2, xmm2
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x30, 0xD2],
                        {2: SRC_WB})
                self.assertEqual(m.xmm[2], EXPECT_WB)


if __name__ == "__main__":
    unittest.main()
