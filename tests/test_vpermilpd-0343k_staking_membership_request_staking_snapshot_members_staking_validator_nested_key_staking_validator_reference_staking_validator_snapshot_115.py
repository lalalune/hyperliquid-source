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


# {evex} vpermilpd xmm1, xmm3, 0x01 (objdump-verified)
CASE = [0x62, 0xF3, 0xFD, 0x08, 0x05, 0xCB, 0x01]
# vpermilpd xmm11, xmm12, 0x01 (high registers)
HIGH = [0x62, 0x53, 0xFD, 0x08, 0x05, 0xDC, 0x01]
# vpermilpd xmm1, [rcx]/[rcx+16]/[rcx-16], 0x01 (disp8 scaled by 16)
MEM = [0x62, 0xF3, 0xFD, 0x08, 0x05, 0x09, 0x01]
MEM16 = [0x62, 0xF3, 0xFD, 0x08, 0x05, 0x49, 0x01, 0x01]
MEM_N16 = [0x62, 0xF3, 0xFD, 0x08, 0x05, 0x49, 0xFF, 0x01]
# vpermilpd xmm1, [rcx+r8], 0x01 (EVEX.X SIB index extension)
SIB = [0x62, 0xB3, 0xFD, 0x08, 0x05, 0x0C, 0x01, 0x01]

# Native vectors (AVX512F/VL execution): src qwords
# 1111111111111111,2222222222222222 with imm8 0x01 (swap) give
# 2222222222222222,1111111111111111; imm8 0x02 is identity,
# 0x00/0x03 broadcast the low/high qword, other imm8 bits ignored.
SRC1 = 0x22222222222222221111111111111111
EXPECT = 0x11111111111111112222222222222222


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.target,
                                  row.size, row.width),
                                 ("vpermilpd", ("x", 1), ("x", 3), 0x01, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.target),
                                 ("vpermilpd", ("x", 11), ("x", 12), 0x01))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.target, row.size),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 0x01, 7))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 8))
                row = dec(mod, MEM_N16)
                self.assertEqual(row.b, ("m", 1, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.op, row.b),
                                 ("vpermilpd", ("m", 1, 8, 1, 0, False)))
                # EVEX.W=0, vvvv!=1111, V'=0 (native #UD),
                # L'L=01/10 (native-valid) and 11 (#UD),
                # EVEX.b reg (#UD) / mem (broadcast, native-valid),
                # z aaa=0 (#UD), writemask aaa=1, z+aaa=1 (valid),
                # R'=0, X=0 mod=3 (xmm16-31 native-valid),
                # pp none/F3/F2 (#UD), m-mmmm 0F/0F38 (#UD),
                # opcode 04 (vpermilps imm8, separate) / 06 / 49 (#UD),
                # legacy 66/REX before EVEX (#UD), VEX form (valid)
                for raw in ([0x62, 0xF3, 0x7D, 0x08, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xF5, 0x08, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x00, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x28, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x48, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x68, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x18, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x18, 0x05, 0x09, 0x01],
                            [0x62, 0xF3, 0xFD, 0x88, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x09, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x89, 0x05, 0xCB, 0x01],
                            [0x62, 0xE3, 0xFD, 0x08, 0x05, 0xCB, 0x01],
                            [0x62, 0xB3, 0xFD, 0x08, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFC, 0x08, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFE, 0x08, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFF, 0x08, 0x05, 0xCB, 0x01],
                            [0x62, 0xF1, 0xFD, 0x08, 0x05, 0xCB, 0x01],
                            [0x62, 0xF2, 0xFD, 0x08, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x08, 0x04, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x08, 0x06, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x08, 0x49, 0xCB, 0x01],
                            [0x66, 0x62, 0xF3, 0xFD, 0x08, 0x05, 0xCB, 0x01],
                            [0x48, 0x62, 0xF3, 0xFD, 0x08, 0x05, 0xCB, 0x01],
                            [0xC4, 0xE3, 0x79, 0x05, 0xCB, 0x01]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: 0, 3: SRC1})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[3], SRC1)
                m = run(mod, HIGH, {11: 0, 12: SRC1})
                self.assertEqual(m.xmm[11], EXPECT)
                # imm8 0x02 identity, 0x00/0x03 broadcast low/high
                # qword, 0xf1 swaps (high imm8 bits ignored)
                m = run(mod, CASE[:-1] + [0x02], {1: 0, 3: SRC1})
                self.assertEqual(m.xmm[1], SRC1)
                m = run(mod, CASE[:-1] + [0x00], {1: 0, 3: SRC1})
                self.assertEqual(m.xmm[1], 0x11111111111111111111111111111111)
                m = run(mod, CASE[:-1] + [0x03], {1: 0, 3: SRC1})
                self.assertEqual(m.xmm[1], 0x22222222222222222222222222222222)
                m = run(mod, CASE[:-1] + [0xF1], {1: 0, 3: SRC1})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM16, {1: 0}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: SRC1})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_N16, {1: 0}, {1: 0x1010},
                        {0x1000: SRC1})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, SIB, {1: 0}, {1: 0x1000, 8: 16},
                        {0x1010: SRC1})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpermilpd xmm3, xmm3, 0x01 (dest = src)
                m = run(mod, [0x62, 0xF3, 0xFD, 0x08, 0x05, 0xDB, 0x01],
                        {3: SRC1})
                self.assertEqual(m.xmm[3], EXPECT)


if __name__ == "__main__":
    unittest.main()
