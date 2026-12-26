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


def run(mod, raw, xmm, regs=None):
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
    machine.step(dec(mod, raw))
    return machine


class AvxVexTests(unittest.TestCase):
    def test_decode(self):
        cases = {"vmovdqa": [0xC5, 0xF9, 0x6F, 0xC1],
                 "vmovdqu": [0xC5, 0xFA, 0x6F, 0xC1],
                 "vpxor": [0xC5, 0xF1, 0xEF, 0xC2],
                 "vpaddd": [0xC5, 0xF1, 0xFE, 0xC2],
                 "vpsubd": [0xC5, 0xF1, 0xFA, 0xC2],
                 "vpand": [0xC5, 0xF1, 0xDB, 0xC2],
                 "vpor": [0xC5, 0xF1, 0xEB, 0xC2]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0xC5, 0xF9, 0x6F, 0xC1],
                        {1: 0x0123456789ABCDEF})
                self.assertEqual(m.xmm[0], 0x0123456789ABCDEF)
                m.xmm[1] = 0xFF00FF00
                m.xmm[2] = 0x0FF00FF0
                m.step(dec(mod, [0xC5, 0xF1, 0xEF, 0xC2]))
                self.assertEqual(m.xmm[0], 0xF0F0F0F0)
                m.step(dec(mod, [0xC5, 0xF1, 0xDB, 0xC2]))
                self.assertEqual(m.xmm[0], 0x0F000F00)
                m.step(dec(mod, [0xC5, 0xF1, 0xEB, 0xC2]))
                self.assertEqual(m.xmm[0], 0xFFF0FFF0)
                m.xmm[1] = (1 << 32) | 5
                m.xmm[2] = (2 << 32) | 7
                m.step(dec(mod, [0xC5, 0xF1, 0xFE, 0xC2]))
                self.assertEqual(m.xmm[0], (3 << 32) | 12)
                m.step(dec(mod, [0xC5, 0xF1, 0xFA, 0xC2]))
                self.assertEqual(m.xmm[0], ((1 << 32) - 1) << 32
                                 | ((1 << 32) - 2))
                m.regs[0] = 0x4000
                m.xmm[0] = 0xAABBCCDD
                m.step(dec(mod, [0xC5, 0xF9, 0x7F, 0x00]))
                self.assertEqual(m.memory.read(0x4000, 16), 0xAABBCCDD)
                m.xmm[0] = 0
                m.step(dec(mod, [0xC5, 0xFA, 0x6F, 0x00]))
                self.assertEqual(m.xmm[0], 0xAABBCCDD)

if __name__ == "__main__":
    unittest.main()
