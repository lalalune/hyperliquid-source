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


# vmovdqa64 xmm1, xmm2 (6F load) and the 7F store form
# with dest xmm2, source xmm1 (EVEX.128)
LOAD_REG = [0x62, 0xF1, 0xFD, 0x08, 0x6F, 0xCA]
STORE_REG = [0x62, 0xF1, 0xFD, 0x08, 0x7F, 0xCA]
# vmovdqa64 xmm1, [rcx] / [rcx], xmm2
LOAD_MEM = [0x62, 0xF1, 0xFD, 0x08, 0x6F, 0x09]
STORE_MEM = [0x62, 0xF1, 0xFD, 0x08, 0x7F, 0x11]
# [rcx+16] forms (disp8 scaled by 16)
LOAD_MEM16 = [0x62, 0xF1, 0xFD, 0x08, 0x6F, 0x49, 0x01]
STORE_MEM16 = [0x62, 0xF1, 0xFD, 0x08, 0x7F, 0x51, 0x01]
# vmovdqa64 xmm11, xmm10 (high registers)
HIGH = [0x62, 0x51, 0xFD, 0x08, 0x6F, 0xDA]
# vmovdqa64 xmm1, [rcx+r8] (EVEX.X SIB index extension)
SIB = [0x62, 0xB1, 0xFD, 0x08, 0x6F, 0x0C, 0x01]

# Native vectors
VALUE = 0x99AABBCCDDEEFF001122334455667788
VALUE2 = 0x0123456789ABCDEFDEADBEEFCAFE1234
FILL = int.from_bytes(b"\xaa" * 16, "little")


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, LOAD_REG)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 ("vmovdqa64", ("x", 1), ("x", 2), 6))
                row = dec(mod, STORE_REG)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vmovdqa64", ("x", 2), ("x", 1)))
                row = dec(mod, LOAD_MEM)
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("m", 1, None, 1, 0, False)))
                row = dec(mod, STORE_MEM)
                self.assertEqual((row.a, row.b),
                                 (("m", 1, None, 1, 0, False), ("x", 2)))
                row = dec(mod, LOAD_MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, STORE_MEM16)
                self.assertEqual(row.a, ("m", 1, None, 1, 16, False))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 10)))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10/11, writemask aaa=1, z with
                # aaa=0 or aaa=1, EVEX.b (register/memory,
                # load/store), pp none/F3/F2, m-mmmm
                # 0F38/0F3A/00, EVEX.W=0, EVEX.vvvv != 1111,
                # EVEX.V'=0, EVEX.R'=0 (reg xmm16+),
                # EVEX.X=0 with mod=3 (r/m xmm16+),
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0xFD, 0x28, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x48, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x68, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x09, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x88, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x89, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x18, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x18, 0x6F, 0x09],
                            [0x62, 0xF1, 0xFD, 0x18, 0x7F, 0x11],
                            [0x62, 0xF1, 0xFD, 0x18, 0x7F, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFE, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFF, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF3, 0xFD, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF0, 0xFD, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xB5, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x00, 0x6F, 0xCA],
                            [0x62, 0xE1, 0xFD, 0x08, 0x6F, 0xC2],
                            [0x62, 0xE1, 0xFD, 0x08, 0x7F, 0x01],
                            [0x62, 0xB1, 0xFD, 0x08, 0x6F, 0xC8],
                            [0x62, 0xB1, 0xFD, 0x08, 0x7F, 0xC8],
                            [0x66, 0x62, 0xF1, 0xFD, 0x08, 0x6F, 0xCA],
                            [0x48, 0x62, 0xF1, 0xFD, 0x08, 0x6F, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                m = run(mod, LOAD_REG, {1: FILL, 2: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                self.assertEqual(m.xmm[2], VALUE)
                m = run(mod, STORE_REG, {1: VALUE2, 2: FILL})
                self.assertEqual(m.xmm[2], VALUE2)
                self.assertEqual(m.xmm[1], VALUE2)
                m = run(mod, HIGH, {10: VALUE, 11: FILL})
                self.assertEqual(m.xmm[11], VALUE)
                # vmovdqa64 xmm1, xmm1: dest aliases source
                m = run(mod, [0x62, 0xF1, 0xFD, 0x08, 0x6F, 0xC9],
                        {1: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, LOAD_MEM, {1: FILL}, {1: 0x1000},
                        {0x1000: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                m = run(mod, LOAD_MEM16, {1: FILL}, {1: 0x1000},
                        {0x1000: FILL, 0x1010: VALUE2})
                self.assertEqual(m.xmm[1], VALUE2)
                m = run(mod, SIB, {1: FILL}, {1: 0x1000, 8: 0x10},
                        {0x1000: FILL, 0x1010: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                m = run(mod, STORE_MEM, {2: VALUE}, {1: 0x1000},
                        {0x1000: FILL, 0x1010: FILL})
                self.assertEqual(m.memory.read(0x1000, 16), VALUE)
                self.assertEqual(m.memory.read(0x1010, 16), FILL)
                m = run(mod, STORE_MEM16, {2: VALUE2}, {1: 0x1000},
                        {0x1000: FILL, 0x1010: FILL})
                self.assertEqual(m.memory.read(0x1010, 16), VALUE2)
                self.assertEqual(m.memory.read(0x1000, 16), FILL)


if __name__ == "__main__":
    unittest.main()
