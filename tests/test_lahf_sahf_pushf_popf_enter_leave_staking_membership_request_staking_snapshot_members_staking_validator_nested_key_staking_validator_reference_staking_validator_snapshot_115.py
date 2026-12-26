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


class FlagFrameTests(unittest.TestCase):
    def test_decode(self):
        cases = {"lahf": [0x9F], "sahf": [0x9E], "pushf": [0x9C],
                 "popf": [0x9D], "enter": [0xC8, 0x10, 0x00, 0x00],
                 "leave": [0xC9]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # sahf from AH=0xC5: SF, ZF, PF, CF set
                m = run(mod, [0x9E], {}, regs={0: 0xC500})
                self.assertTrue(m.sf and m.zf and m.pf and m.cf)
                self.assertFalse(m.af)
                # lahf writes them back into AH
                m.regs[0] = 0
                m.step(dec(mod, [0x9F]))
                self.assertEqual(m.regs[0] >> 8 & 0xFF, 0xC7)
                # pushf / popf round-trip through the stack
                m.regs[4] = 0x8000
                m.step(dec(mod, [0x9C]))
                self.assertEqual(m.regs[4], 0x7FF8)
                self.assertEqual(m.memory.read(0x7FF8, 8) & 0x8D5,
                                 0xC5)
                m.cf = m.zf = m.sf = m.pf = False
                m.step(dec(mod, [0x9D]))
                self.assertEqual(m.regs[4], 0x8000)
                self.assertTrue(m.sf and m.zf and m.pf and m.cf)
                # enter 16, 0 then leave
                m.regs[4], m.regs[5] = 0x8000, 0x9000
                m.step(dec(mod, [0xC8, 0x10, 0x00, 0x00]))
                self.assertEqual(m.memory.read(0x7FF8, 8), 0x9000)
                self.assertEqual((m.regs[5], m.regs[4]),
                                 (0x7FF8, 0x7FE8))
                m.step(dec(mod, [0xC9]))
                self.assertEqual((m.regs[5], m.regs[4]),
                                 (0x9000, 0x8000))

if __name__ == "__main__":
    unittest.main()
