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


# {evex} vpshuflw xmm1, xmm3, 0x1b (objdump-verified)
CASE = [0x62, 0xF1, 0x7F, 0x08, 0x70, 0xCB, 0x1B]
# vpshuflw xmm11, xmm12, 0xe4 (high registers, identity imm)
HIGH = [0x62, 0x51, 0x7F, 0x08, 0x70, 0xDC, 0xE4]
# vpshuflw xmm1, [rcx]/[rcx+16]/[rcx-16], 0x1b (disp8 scaled by 16)
MEM = [0x62, 0xF1, 0x7F, 0x08, 0x70, 0x09, 0x1B]
MEM16 = [0x62, 0xF1, 0x7F, 0x08, 0x70, 0x49, 0x01, 0x1B]
MEM_N16 = [0x62, 0xF1, 0x7F, 0x08, 0x70, 0x49, 0xFF, 0x1B]
# vpshuflw xmm1, [rcx+r8], 0x1b (EVEX.X SIB index extension)
SIB = [0x62, 0xB1, 0x7F, 0x08, 0x70, 0x0C, 0x01, 0x1B]

# Native vectors (AVX512BW/VL execution): src words
# 1111,2222,3333,4444,5555,6666,7777,8888 with imm8 0x1b give
# low words 4444,3333,2222,1111 and high words unchanged;
# imm8 0xe4 is identity.
SRC1 = 0x88887777666655554444333322221111
EXPECT = 0x88887777666655551111222233334444


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.target,
                                  row.size, row.width),
                                 ("vpshuflw", ("x", 1), ("x", 3), 0x1B, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.target),
                                 ("vpshuflw", ("x", 11), ("x", 12), 0xE4))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.target, row.size),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 0x1B, 7))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 8))
                row = dec(mod, MEM_N16)
                self.assertEqual(row.b, ("m", 1, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.op, row.b),
                                 ("vpshuflw", ("m", 1, 8, 1, 0, False)))
                # EVEX.W=1 (native-valid, separate variant),
                # vvvv!=1111, V'=0 (native #UD),
                # L'L=01/10 (native-valid) and 11 (#UD),
                # EVEX.b reg/mem (#UD), z aaa=0 (#UD),
                # writemask aaa=1 and z+aaa=1 (native-valid),
                # R'=0, X=0 mod=3 (xmm16-31 native-valid),
                # pp none (#UD), pp 66/F3 (vpshufd/hw),
                # m-mmmm 0F38/0F3A (#UD), opcode 71 (#UD),
                # legacy 66/REX before EVEX (#UD), VEX form
                for raw in ([0x62, 0xF1, 0xFF, 0x08, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x77, 0x08, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x00, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x28, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x48, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x68, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x18, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x18, 0x70, 0x09, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x88, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x09, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x89, 0x70, 0xCB, 0x1B],
                            [0x62, 0xE1, 0x7F, 0x08, 0x70, 0xCB, 0x1B],
                            [0x62, 0xB1, 0x7F, 0x08, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7C, 0x08, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7D, 0x08, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7E, 0x08, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF2, 0x7F, 0x08, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF3, 0x7F, 0x08, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x08, 0x71, 0xCB, 0x1B],
                            [0x66, 0x62, 0xF1, 0x7F, 0x08, 0x70, 0xCB, 0x1B],
                            [0x48, 0x62, 0xF1, 0x7F, 0x08, 0x70, 0xCB, 0x1B],
                            [0xC5, 0xFB, 0x70, 0xCB, 0x1B]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: 0, 3: SRC1})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[3], SRC1)
                m = run(mod, HIGH, {11: 0, 12: SRC1})
                self.assertEqual(m.xmm[11], SRC1)
                # imm8 0x00 broadcasts low word0, 0xff low word3;
                # high words stay 5555,6666,7777,8888 either way
                m = run(mod, CASE[:-1] + [0x00], {1: 0, 3: SRC1})
                self.assertEqual(m.xmm[1], 0x88887777666655551111111111111111)
                m = run(mod, CASE[:-1] + [0xFF], {1: 0, 3: SRC1})
                self.assertEqual(m.xmm[1], 0x88887777666655554444444444444444)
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
                # vpshuflw xmm3, xmm3, 0x1b (dest = src)
                m = run(mod, [0x62, 0xF1, 0x7F, 0x08, 0x70, 0xDB, 0x1B],
                        {3: SRC1})
                self.assertEqual(m.xmm[3], EXPECT)


if __name__ == "__main__":
    unittest.main()
