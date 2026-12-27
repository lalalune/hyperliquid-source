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


# vmovdqu16 xmm1, xmm2 (load) / vmovdqu16 xmm2, xmm1 (store)
LOAD = [0x62, 0xF1, 0xFF, 0x08, 0x6F, 0xCA]
STORE = [0x62, 0xF1, 0xFF, 0x08, 0x7F, 0xCA]
# vmovdqu16 xmm11, xmm10 / vmovdqu16 xmm10, xmm11 (high regs)
HIGH = [0x62, 0x51, 0xFF, 0x08, 0x6F, 0xDA]
HIGH_STORE = [0x62, 0x51, 0xFF, 0x08, 0x7F, 0xDA]
# vmovdqu16 xmm1, [rcx] / vmovdqu16 [rcx], xmm1
MEM_LOAD = [0x62, 0xF1, 0xFF, 0x08, 0x6F, 0x09]
MEM_STORE = [0x62, 0xF1, 0xFF, 0x08, 0x7F, 0x09]
# [rcx+16] with disp8=1 (disp8 scaled by 16)
MEM16_LOAD = [0x62, 0xF1, 0xFF, 0x08, 0x6F, 0x49, 0x01]
MEM16_STORE = [0x62, 0xF1, 0xFF, 0x08, 0x7F, 0x49, 0x01]
# vmovdqu16 xmm1, [rax+rcx*2+16] (SIB)
SIB_LOAD = [0x62, 0xF1, 0xFF, 0x08, 0x6F, 0x4C, 0x48, 0x01]

VALUE = 0x0F0E0D0C0B0A09080706050403020100
ALL_ONES = (1 << 128) - 1


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, LOAD)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 ("vmovdqu16", ("x", 1), ("x", 2), 6))
                row = dec(mod, STORE)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 ("vmovdqu16", ("x", 2), ("x", 1), 6))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 10)))
                row = dec(mod, HIGH_STORE)
                self.assertEqual((row.a, row.b), (("x", 10), ("x", 11)))
                row = dec(mod, MEM_LOAD)
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("m", 1, None, 1, 0, False)))
                row = dec(mod, MEM_STORE)
                self.assertEqual((row.a, row.b),
                                 (("m", 1, None, 1, 0, False), ("x", 1)))
                row = dec(mod, MEM16_LOAD)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM16_STORE)
                self.assertEqual((row.a, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, SIB_LOAD)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, 1, 2, 16, False), 8))
                # L'L=01/10, pp none/66/F3, m-mmmm
                # none/0F38/0F3A, EVEX.W=0, EVEX.vvvv
                # != 1111, EVEX.V'=0, z with aaa=0,
                # writemask aaa=1 (unsupported),
                # EVEX.b, EVEX.R'=0 (reg xmm16+),
                # mod=3 with EVEX.X=0 (r/m xmm16+),
                # other opcode, legacy prefix or REX
                # before EVEX, and the VEX form
                for raw in ([0x62, 0xF1, 0xFF, 0x28, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFF, 0x48, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFE, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF0, 0xFF, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF2, 0xFF, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF3, 0xFF, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xF7, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFF, 0x00, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFF, 0x88, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFF, 0x09, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFF, 0x18, 0x6F, 0xCA],
                            [0x62, 0xE1, 0xFF, 0x08, 0x6F, 0xCA],
                            [0x62, 0xB1, 0xFF, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFF, 0x08, 0x6E, 0xCA],
                            [0x62, 0xF1, 0xFF, 0x08, 0x7E, 0xCA],
                            [0x66, 0x62, 0xF1, 0xFF, 0x08, 0x6F, 0xCA],
                            [0x48, 0x62, 0xF1, 0xFF, 0x08, 0x6F, 0xCA],
                            [0xC4, 0xE1, 0x7D, 0x6F, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                m = run(mod, LOAD, {1: ALL_ONES, 2: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                self.assertEqual(m.xmm[2], VALUE)
                m = run(mod, STORE, {1: VALUE, 2: ALL_ONES})
                self.assertEqual(m.xmm[2], VALUE)
                m = run(mod, HIGH, {10: VALUE, 11: ALL_ONES})
                self.assertEqual(m.xmm[11], VALUE)
                m = run(mod, HIGH_STORE, {10: ALL_ONES, 11: VALUE})
                self.assertEqual(m.xmm[10], VALUE)
                # dest aliases source, load and store forms
                m = run(mod, [0x62, 0xF1, 0xFF, 0x08, 0x6F, 0xC9],
                        {1: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                m = run(mod, [0x62, 0xF1, 0xFF, 0x08, 0x7F, 0xC9],
                        {1: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM_LOAD, {1: ALL_ONES}, {1: 0x1000},
                        {0x1000: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                m = run(mod, MEM_STORE, {1: VALUE}, {1: 0x1000},
                        {0x1000: ALL_ONES, 0x1010: ALL_ONES})
                self.assertEqual(m.memory.read(0x1000, 16), VALUE)
                self.assertEqual(m.memory.read(0x1010, 16), ALL_ONES)
                m = run(mod, MEM16_LOAD, {1: ALL_ONES}, {1: 0x1000},
                        {0x1000: ALL_ONES, 0x1010: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                m = run(mod, MEM16_STORE, {1: VALUE}, {1: 0x1000},
                        {0x1000: ALL_ONES, 0x1010: ALL_ONES})
                self.assertEqual(m.memory.read(0x1010, 16), VALUE)
                self.assertEqual(m.memory.read(0x1000, 16), ALL_ONES)
                # SIB: [rax+rcx*2+16] = 0x1000+0x20+16
                m = run(mod, SIB_LOAD, {1: ALL_ONES},
                        {0: 0x1000, 1: 0x10}, {0x1030: VALUE})
                self.assertEqual(m.xmm[1], VALUE)


if __name__ == "__main__":
    unittest.main()
