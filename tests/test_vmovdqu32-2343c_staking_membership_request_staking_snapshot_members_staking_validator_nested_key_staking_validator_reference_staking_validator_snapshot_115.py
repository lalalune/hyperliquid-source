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


# vmovdqu32 xmm2, xmm1 (load) / vmovdqu32 xmm2, xmm1 (store 7F)
LOAD = [0x62, 0xF1, 0x7E, 0x08, 0x6F, 0xD1]
STORE = [0x62, 0xF1, 0x7E, 0x08, 0x7F, 0xCA]
# vmovdqu32 xmm10, xmm11 (high registers)
HIGH = [0x62, 0x51, 0x7E, 0x08, 0x6F, 0xD3]
# vmovdqu32 xmm2, [rcx] / [rcx+16] (disp8 scaled by 16)
MEM_LOAD = [0x62, 0xF1, 0x7E, 0x08, 0x6F, 0x11]
MEM_LOAD16 = [0x62, 0xF1, 0x7E, 0x08, 0x6F, 0x51, 0x01]
# vmovdqu32 [rcx], xmm1 / [rcx+16], xmm1
MEM_STORE = [0x62, 0xF1, 0x7E, 0x08, 0x7F, 0x09]
MEM_STORE16 = [0x62, 0xF1, 0x7E, 0x08, 0x7F, 0x49, 0x01]
# vmovdqu32 xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB = [0x62, 0xB1, 0x7E, 0x08, 0x6F, 0x14, 0x01]

# Native vector: dwords copied unchanged
SRC = sum(v << (32 * i) for i, v in
          enumerate([0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF00]))
FULL = (1 << 128) - 1


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, LOAD)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vmovdqu32", ("x", 2), ("x", 1), 6, 16))
                row = dec(mod, STORE)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vmovdqu32", ("x", 2), ("x", 1)))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 10), ("x", 11)))
                row = dec(mod, MEM_LOAD)
                self.assertEqual((row.a, row.b),
                                 (("x", 2), ("m", 1, None, 1, 0, False)))
                row = dec(mod, MEM_LOAD16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_STORE)
                self.assertEqual((row.a, row.b),
                                 (("m", 1, None, 1, 0, False), ("x", 1)))
                row = dec(mod, MEM_STORE16)
                self.assertEqual((row.a, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # writemask aaa=1 (valid, unmodelled), z with
                # aaa=0 (#UD), L'L=01/10 (valid ymm/zmm,
                # unmodelled), L'L=11 (#UD), EVEX.b register
                # and memory (#UD), pp none (#UD), pp 66/F2
                # (VMOVDQA32/VMOVDQU8), m-mmmm 0F38/0F3A
                # (#UD), EVEX.W=1 (VMOVDQU64), EVEX.vvvv !=
                # 1111 (#UD), EVEX.V'=0 (#UD), EVEX.R'=0 and
                # EVEX.X=0 with mod=3 (xmm16-31, valid but
                # unmodelled), legacy prefix or REX before
                # EVEX (#UD), VEX form (VMOVDQU; legacy
                # MOVDQU already decoded)
                for raw in ([0x62, 0xF1, 0x7E, 0x09, 0x6F, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x09, 0x7F, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x88, 0x6F, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x28, 0x6F, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x48, 0x6F, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x68, 0x6F, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x18, 0x6F, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x18, 0x6F, 0x11],
                            [0x62, 0xF1, 0x7E, 0x18, 0x7F, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x18, 0x7F, 0x09],
                            [0x62, 0xF1, 0x7C, 0x08, 0x6F, 0xD1],
                            [0x62, 0xF1, 0x7D, 0x08, 0x6F, 0xD1],
                            [0x62, 0xF1, 0x7F, 0x08, 0x6F, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x6F, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x08, 0x6F, 0xD1],
                            [0x62, 0xF1, 0xFE, 0x08, 0x6F, 0xD1],
                            [0x62, 0xF1, 0x76, 0x08, 0x6F, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x00, 0x6F, 0xD1],
                            [0x62, 0xE1, 0x7E, 0x08, 0x6F, 0xD1],
                            [0x62, 0xB1, 0x7E, 0x08, 0x6F, 0xD1],
                            [0x62, 0xE1, 0x7E, 0x08, 0x7F, 0xCA],
                            [0x62, 0xB1, 0x7E, 0x08, 0x7F, 0xCA],
                            [0x66, 0x62, 0xF1, 0x7E, 0x08, 0x6F, 0xD1],
                            [0x48, 0x62, 0xF1, 0x7E, 0x08, 0x6F, 0xD1],
                            [0xC4, 0xE1, 0x7A, 0x6F, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="load-reg"):
                m = run(mod, LOAD, {1: SRC, 2: FULL})
                self.assertEqual(m.xmm[2], SRC)
                self.assertEqual(m.xmm[1], SRC)
            with self.subTest(mod=mod.__name__, op="store-reg"):
                m = run(mod, STORE, {1: SRC, 2: FULL})
                self.assertEqual(m.xmm[2], SRC)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM_LOAD, {2: FULL}, {1: 0x1000},
                        {0x1000: SRC})
                self.assertEqual(m.xmm[2], SRC)
                m = run(mod, MEM_LOAD16, {2: FULL}, {1: 0x1000},
                        {0x1010: SRC})
                self.assertEqual(m.xmm[2], SRC)
                m = run(mod, MEM_STORE, {1: SRC}, {1: 0x1000},
                        {0x1000: FULL, 0x1010: FULL})
                self.assertEqual(m.memory.read(0x1000, 16), SRC)
                self.assertEqual(m.memory.read(0x1010, 16), FULL)
                m = run(mod, MEM_STORE16, {1: SRC}, {1: 0x1000},
                        {0x1000: FULL})
                self.assertEqual(m.memory.read(0x1010, 16), SRC)
                self.assertEqual(m.memory.read(0x1000, 16), FULL)
            with self.subTest(mod=mod.__name__, op="high-alias-sib"):
                m = run(mod, HIGH, {11: SRC, 10: FULL})
                self.assertEqual(m.xmm[10], SRC)
                # vmovdqu32 xmm1, xmm1 load and store: alias
                m = run(mod, [0x62, 0xF1, 0x7E, 0x08, 0x6F, 0xC9],
                        {1: SRC})
                self.assertEqual(m.xmm[1], SRC)
                m = run(mod, [0x62, 0xF1, 0x7E, 0x08, 0x7F, 0xC9],
                        {1: SRC})
                self.assertEqual(m.xmm[1], SRC)
                m = run(mod, SIB, {2: FULL}, {1: 0x1000, 8: 0x20},
                        {0x1020: SRC})
                self.assertEqual(m.xmm[2], SRC)


if __name__ == "__main__":
    unittest.main()
