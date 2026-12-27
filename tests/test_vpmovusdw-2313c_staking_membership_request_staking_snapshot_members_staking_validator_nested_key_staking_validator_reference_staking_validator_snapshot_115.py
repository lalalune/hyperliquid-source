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


# vpmovusdw xmm2, xmm1 / vpmovsdw xmm2, xmm1 (EVEX.128)
CASE_US = [0x62, 0xF2, 0x7E, 0x08, 0x13, 0xCA]
CASE_S = [0x62, 0xF2, 0x7E, 0x08, 0x23, 0xCA]
# vpmovusdw xmm10, xmm11 (high registers)
HIGH = [0x62, 0x52, 0x7E, 0x08, 0x13, 0xDA]
# vpmovusdw [rcx], xmm1 and vpmovsdw [rcx+8], xmm1 (disp8 scaled by 8)
MEM = [0x62, 0xF2, 0x7E, 0x08, 0x13, 0x09]
MEM8 = [0x62, 0xF2, 0x7E, 0x08, 0x23, 0x49, 0x01]

# Native vectors: unsigned dwords saturate to 0..65535,
# signed dwords saturate to -32768..32767
SRC_US = sum(v << (32 * i) for i, v in enumerate([0, 65535, 65536, 0xFFFFFFFF]))
EXPECT_US = sum(v << (16 * i) for i, v in enumerate([0, 0xFFFF, 0xFFFF, 0xFFFF]))
SRC_US2 = sum(v << (32 * i) for i, v in enumerate([1, 70000, 0x80000000, 12345]))
EXPECT_US2 = sum(v << (16 * i) for i, v in enumerate([1, 0xFFFF, 0xFFFF, 12345]))
SRC_S = sum((v & 0xFFFFFFFF) << (32 * i)
            for i, v in enumerate([-32769, -32768, 32767, 32768]))
EXPECT_S = sum((v & 0xFFFF) << (16 * i)
               for i, v in enumerate([-32768, -32768, 32767, 32767]))
SRC_S2 = sum((v & 0xFFFFFFFF) << (32 * i)
             for i, v in enumerate([-2147483648, -1, 0, 2147483647]))
EXPECT_S2 = sum((v & 0xFFFF) << (16 * i)
                for i, v in enumerate([-32768, -1, 0, 32767]))
FULL = (1 << 128) - 1


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_US)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vpmovusdw", ("x", 2), ("x", 1), 6, 8))
                row = dec(mod, CASE_S)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovsdw", ("x", 2), ("x", 1)))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 10), ("x", 11)))
                row = dec(mod, MEM)
                self.assertEqual(row.a, ("m", 1, None, 1, 0, False))
                self.assertEqual(row.b, ("x", 1))
                row = dec(mod, MEM8)
                self.assertEqual((row.a, row.size),
                                 (("m", 1, None, 1, 8, False), 7))
                # L'L=01/10, pp none/F2, m-mmmm 0F/0F3A, EVEX.W=1,
                # EVEX.vvvv != 1111, EVEX.V'=0, z with aaa=0,
                # writemask aaa=1 (unsupported), EVEX.b (register
                # and memory destination), EVEX.R'=0 (source
                # xmm16+), EVEX.X=0 with register dest (dest
                # xmm16+), legacy prefix or REX before EVEX, and
                # the VEX and legacy forms
                for raw in ([0x62, 0xF2, 0x7E, 0x28, 0x13, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x48, 0x13, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x13, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x08, 0x13, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x13, 0xCA],
                            [0x62, 0xF3, 0x7E, 0x08, 0x13, 0xCA],
                            [0x62, 0xF2, 0xFE, 0x08, 0x13, 0xCA],
                            [0x62, 0xF2, 0x76, 0x08, 0x13, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x00, 0x13, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x88, 0x13, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x09, 0x13, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x18, 0x13, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x18, 0x13, 0x09],
                            [0x62, 0xE2, 0x7E, 0x08, 0x13, 0xDA],
                            [0x62, 0xB2, 0x7E, 0x08, 0x13, 0xCA],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x13, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x13, 0xCA],
                            [0xF3, 0x0F, 0x38, 0x13, 0xCA],
                            [0xC4, 0xE2, 0x7A, 0x13, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="unsigned"):
                m = run(mod, CASE_US, {1: SRC_US, 2: FULL})
                self.assertEqual(m.xmm[2], EXPECT_US)
                self.assertEqual(m.xmm[1], SRC_US)
                m = run(mod, CASE_US, {1: SRC_US2, 2: FULL})
                self.assertEqual(m.xmm[2], EXPECT_US2)
            with self.subTest(mod=mod.__name__, op="signed"):
                m = run(mod, CASE_S, {1: SRC_S, 2: FULL})
                self.assertEqual(m.xmm[2], EXPECT_S)
                m = run(mod, CASE_S, {1: SRC_S2, 2: FULL})
                self.assertEqual(m.xmm[2], EXPECT_S2)
            with self.subTest(mod=mod.__name__, op="mem-store"):
                m = run(mod, MEM, {1: SRC_US}, {1: 0x1000}, {0x1000: FULL})
                self.assertEqual(m.memory.read(0x1000, 8), EXPECT_US)
                self.assertEqual(m.memory.read(0x1008, 8), (1 << 64) - 1)
                m = run(mod, MEM8, {1: SRC_S}, {1: 0x1000}, {0x1000: FULL})
                self.assertEqual(m.memory.read(0x1008, 8), EXPECT_S)
                self.assertEqual(m.memory.read(0x1000, 8), (1 << 64) - 1)
            with self.subTest(mod=mod.__name__, op="high-and-alias"):
                m = run(mod, HIGH, {11: SRC_US, 10: FULL})
                self.assertEqual(m.xmm[10], EXPECT_US)
                # vpmovusdw xmm1, xmm1: destination aliases source
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x13, 0xC9],
                        {1: SRC_US})
                self.assertEqual(m.xmm[1], EXPECT_US)


if __name__ == "__main__":
    unittest.main()
