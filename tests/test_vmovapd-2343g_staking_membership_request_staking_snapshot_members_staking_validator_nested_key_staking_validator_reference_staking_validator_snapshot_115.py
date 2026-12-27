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


# vmovapd xmm1, xmm3 (EVEX.128 load) and the store form
# vmovapd xmm1, xmm3 via opcode 29 (reg=xmm3 source,
# r/m=xmm1 destination)
LOAD = [0x62, 0xF1, 0xFD, 0x08, 0x28, 0xCB]
STORE_REG = [0x62, 0xF1, 0xFD, 0x08, 0x29, 0xD9]
# vmovapd xmm11, xmm9 and vmovapd xmm9, xmm11 (high regs)
HIGH_LOAD = [0x62, 0x51, 0xFD, 0x08, 0x28, 0xD9]
HIGH_STORE = [0x62, 0x51, 0xFD, 0x08, 0x29, 0xD9]
# vmovapd xmm1, [rcx] / [rcx], xmm1 and [rcx+16] forms
# (disp8 scaled by 16)
MEM_LOAD = [0x62, 0xF1, 0xFD, 0x08, 0x28, 0x09]
MEM_STORE = [0x62, 0xF1, 0xFD, 0x08, 0x29, 0x09]
MEM16_LOAD = [0x62, 0xF1, 0xFD, 0x08, 0x28, 0x49, 0x01]
MEM16_STORE = [0x62, 0xF1, 0xFD, 0x08, 0x29, 0x49, 0x01]
# vmovapd xmm1, [rax+rcx*2+32] (SIB, disp8=2)
SIB_LOAD = [0x62, 0xF1, 0xFD, 0x08, 0x28, 0x4C, 0x48, 0x02]

# Native vector pattern, copied unchanged in both
# directions
PAT = 0x99AABBCCDDEEFF001122334455667788


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, LOAD)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 ("vmovapd", ("x", 1), ("x", 3), 6))
                row = dec(mod, STORE_REG)
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("x", 3)))
                row = dec(mod, HIGH_LOAD)
                self.assertEqual((row.a, row.b),
                                 (("x", 11), ("x", 9)))
                row = dec(mod, HIGH_STORE)
                self.assertEqual((row.a, row.b),
                                 (("x", 9), ("x", 11)))
                row = dec(mod, MEM_LOAD)
                self.assertEqual(row.b, ("m", 1, None, 1, 0, False))
                row = dec(mod, MEM_STORE)
                self.assertEqual((row.a, row.b),
                                 (("m", 1, None, 1, 0, False),
                                  ("x", 1)))
                row = dec(mod, MEM16_LOAD)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, SIB_LOAD)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, 1, 2, 32, False), 8))
                # L'L=01/10, pp none/F3/F2, EVEX.W=0,
                # m-mmmm 0F38/0F3A, EVEX.vvvv != 1111,
                # EVEX.V'=0, z with aaa=0, writemask aaa=1
                # (unsupported), EVEX.b with a register or
                # memory operand (no broadcast),
                # EVEX.R'=0 (xmm16+), EVEX.X=0 with mod=3
                # (r/m xmm16+), other opcode, legacy prefix
                # or REX before EVEX, and the VEX form
                for raw in ([0x62, 0xF1, 0xFD, 0x28, 0x28, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x48, 0x28, 0xCB],
                            [0x62, 0xF1, 0xFC, 0x08, 0x28, 0xCB],
                            [0x62, 0xF1, 0xFE, 0x08, 0x28, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x08, 0x28, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x08, 0x28, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x08, 0x28, 0xCB],
                            [0x62, 0xF3, 0xFD, 0x08, 0x28, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x28, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x00, 0x28, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x88, 0x28, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x09, 0x28, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x18, 0x28, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x18, 0x28, 0x09],
                            [0x62, 0xE1, 0xFD, 0x08, 0x28, 0xCB],
                            [0x62, 0xB1, 0xFD, 0x08, 0x28, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x08, 0x10, 0xCB],
                            [0x66, 0x62, 0xF1, 0xFD, 0x08, 0x28, 0xCB],
                            [0x48, 0x62, 0xF1, 0xFD, 0x08, 0x28, 0xCB],
                            [0xC5, 0xF9, 0x28, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                m = run(mod, LOAD, {1: 0, 3: PAT})
                self.assertEqual(m.xmm[1], PAT)
                self.assertEqual(m.xmm[3], PAT)
                m = run(mod, STORE_REG, {1: 0, 3: PAT})
                self.assertEqual(m.xmm[1], PAT)
                m = run(mod, HIGH_LOAD, {11: 0, 9: PAT})
                self.assertEqual(m.xmm[11], PAT)
                m = run(mod, HIGH_STORE, {9: 0, 11: PAT})
                self.assertEqual(m.xmm[9], PAT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM_LOAD, {1: 0},
                        {1: 0x1000}, {0x1000: PAT})
                self.assertEqual(m.xmm[1], PAT)
                m = run(mod, MEM16_LOAD, {1: 0},
                        {1: 0x1000}, {0x1010: PAT})
                self.assertEqual(m.xmm[1], PAT)
                m = run(mod, SIB_LOAD, {1: 0},
                        {0: 0x1000, 1: 0x10}, {0x1040: PAT})
                self.assertEqual(m.xmm[1], PAT)
                m = run(mod, MEM_STORE, {1: PAT}, {1: 0x1000})
                self.assertEqual(m.memory.read(0x1000, 16), PAT)
                m = run(mod, MEM16_STORE, {1: PAT}, {1: 0x1000})
                self.assertEqual(m.memory.read(0x1010, 16), PAT)
                self.assertEqual(m.memory.read(0x1000, 16), 0)


if __name__ == "__main__":
    unittest.main()
