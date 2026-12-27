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


# vmovdqa32 xmm1, xmm2 load (6F, dest is reg) and store (7F, dest is r/m)
LOAD = [0x62, 0xF1, 0x7D, 0x08, 0x6F, 0xCA]
STORE = [0x62, 0xF1, 0x7D, 0x08, 0x7F, 0xD1]
# vmovdqa32 xmm11, xmm10 load and store (high registers)
HIGH_LOAD = [0x62, 0x51, 0x7D, 0x08, 0x6F, 0xDA]
HIGH_STORE = [0x62, 0x51, 0x7D, 0x08, 0x7F, 0xD3]
# vmovdqa32 xmm1, [rcx] / [rcx+16] (disp8 scaled by 16)
LOAD_MEM = [0x62, 0xF1, 0x7D, 0x08, 0x6F, 0x09]
LOAD_MEM16 = [0x62, 0xF1, 0x7D, 0x08, 0x6F, 0x49, 0x01]
# vmovdqa32 [rcx], xmm2 / [rcx+16], xmm2
STORE_MEM = [0x62, 0xF1, 0x7D, 0x08, 0x7F, 0x11]
STORE_MEM16 = [0x62, 0xF1, 0x7D, 0x08, 0x7F, 0x51, 0x01]
# vmovdqa32 xmm1, [rcx+r8] and [rcx+r8], xmm2 (EVEX.X SIB index extension)
LOAD_SIB = [0x62, 0xB1, 0x7D, 0x08, 0x6F, 0x0C, 0x01]
STORE_SIB = [0x62, 0xB1, 0x7D, 0x08, 0x7F, 0x14, 0x01]

# Native vector: bytes i*7+1 for i in 0..15 moved verbatim
SRC = sum(((i * 7 + 1) & 0xFF) << (8 * i) for i in range(16))
ALL_ONES = (1 << 128) - 1


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, LOAD)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vmovdqa32", ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, STORE)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vmovdqa32", ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, HIGH_LOAD)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 10)))
                row = dec(mod, HIGH_STORE)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 10)))
                row = dec(mod, LOAD_MEM)
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("m", 1, None, 1, 0, False)))
                row = dec(mod, LOAD_MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, STORE_MEM)
                self.assertEqual((row.a, row.b),
                                 (("m", 1, None, 1, 0, False), ("x", 2)))
                row = dec(mod, STORE_MEM16)
                self.assertEqual((row.a, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, LOAD_SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                row = dec(mod, STORE_SIB)
                self.assertEqual(row.a, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (ymm/zmm, unsupported), pp none
                # (native #UD) and pp F3/F2 (VMOVDQU32/8, a
                # different instruction), m-mmmm 0F38/0F3A,
                # EVEX.W=1 (VMOVDQA64), EVEX.vvvv != 1111,
                # EVEX.V'=0, z with aaa=0, writemask aaa=1
                # (unsupported), EVEX.b (no broadcast for this
                # move, register and memory forms), EVEX.R'=0
                # (reg field xmm16+), EVEX.X=0 with mod=3 (r/m
                # xmm16+), other opcode, legacy prefix or REX
                # before EVEX, and the VEX form (AVX VMOVDQA)
                for raw in ([0x62, 0xF1, 0x7D, 0x28, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x48, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x75, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x00, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x88, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x88, 0x7F, 0xD1],
                            [0x62, 0xF1, 0x7D, 0x09, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x18, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x18, 0x6F, 0x09],
                            [0x62, 0xF1, 0x7D, 0x18, 0x7F, 0xD1],
                            [0x62, 0xF1, 0x7D, 0x18, 0x7F, 0x11],
                            [0x62, 0xE1, 0x7D, 0x08, 0x6F, 0xCA],
                            [0x62, 0xE1, 0x7D, 0x08, 0x7F, 0xD1],
                            [0x62, 0xB1, 0x7D, 0x08, 0x6F, 0xCA],
                            [0x62, 0xB1, 0x7D, 0x08, 0x7F, 0xD1],
                            [0x62, 0xF1, 0x7D, 0x08, 0x00, 0xCA],
                            [0x66, 0x62, 0xF1, 0x7D, 0x08, 0x6F, 0xCA],
                            [0xF3, 0x62, 0xF1, 0x7D, 0x08, 0x6F, 0xCA],
                            [0x48, 0x62, 0xF1, 0x7D, 0x08, 0x6F, 0xCA],
                            [0xC5, 0xF9, 0x6F, 0xCA],
                            [0xC5, 0xF9, 0x7F, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # dest preset all-ones: full 128-bit replace
                m = run(mod, LOAD, {1: ALL_ONES, 2: SRC})
                self.assertEqual(m.xmm[1], SRC)
                self.assertEqual(m.xmm[2], SRC)
                m = run(mod, STORE, {1: ALL_ONES, 2: SRC})
                self.assertEqual(m.xmm[1], SRC)
                m = run(mod, HIGH_LOAD, {10: SRC})
                self.assertEqual(m.xmm[11], SRC)
                m = run(mod, HIGH_STORE, {10: SRC})
                self.assertEqual(m.xmm[11], SRC)
                # vmovdqa32 xmm1, xmm1 both forms: dest aliases source
                m = run(mod, [0x62, 0xF1, 0x7D, 0x08, 0x6F, 0xC9],
                        {1: SRC})
                self.assertEqual(m.xmm[1], SRC)
                m = run(mod, [0x62, 0xF1, 0x7D, 0x08, 0x7F, 0xC9],
                        {1: SRC})
                self.assertEqual(m.xmm[1], SRC)
            with self.subTest(mod=mod.__name__, op="mem"):
                filler = sum(0xBB << (8 * i) for i in range(16))
                m = run(mod, LOAD_MEM, {1: ALL_ONES}, {1: 0x1000},
                        {0x1000: SRC})
                self.assertEqual(m.xmm[1], SRC)
                m = run(mod, LOAD_MEM16, {}, {1: 0x1000},
                        {0x1000: filler, 0x1010: SRC})
                self.assertEqual(m.xmm[1], SRC)
                m = run(mod, STORE_MEM, {2: SRC}, {1: 0x1000},
                        {0x1000: filler, 0x1010: filler})
                self.assertEqual(m.memory.read(0x1000, 16), SRC)
                self.assertEqual(m.memory.bytes_at(0x1010, 4),
                                 b"\xbb\xbb\xbb\xbb")
                m = run(mod, STORE_MEM16, {2: SRC}, {1: 0x1000},
                        {0x1000: filler, 0x1010: filler})
                self.assertEqual(m.memory.read(0x1010, 16), SRC)
                self.assertEqual(m.memory.bytes_at(0x1000, 4),
                                 b"\xbb\xbb\xbb\xbb")


if __name__ == "__main__":
    unittest.main()
