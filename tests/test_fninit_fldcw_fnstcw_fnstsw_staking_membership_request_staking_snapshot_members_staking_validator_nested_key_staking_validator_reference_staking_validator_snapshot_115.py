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


class X87ControlTests(unittest.TestCase):
    def test_decode_and_execute(self):
        cases = {"fninit": [0xDB, 0xE3], "fnclex": [0xDB, 0xE2],
                 "fldcw": [0xD9, 0x28], "fnstcw": [0xD9, 0x38],
                 "fnstsw": [0xDF, 0xE0], "fwait": [0x9B],
                 "fnop": [0xD9, 0xD0]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0xDB, 0xE3], {}, regs={0: 0x4000})
                # fninit resets the control word; store it out
                m.step(dec(mod, [0xD9, 0x38]))       # fnstcw [rax]
                self.assertEqual(m.memory.read(0x4000, 2), 0x037F)
                # load a new control word and read it back
                m.memory.write(0x4000, 2, 0x0F7F)
                m.step(dec(mod, [0xD9, 0x28]))       # fldcw [rax]
                m.regs[0] = 0x4100
                m.step(dec(mod, [0xD9, 0x38]))
                self.assertEqual(m.memory.read(0x4100, 2), 0x0F7F)
                # status word starts clear; fnstsw ax and mem forms
                m.regs[0] = 0xDEAD0000
                m.step(dec(mod, [0xDF, 0xE0]))       # fnstsw ax
                self.assertEqual(m.regs[0] & 0xFFFF, 0)
                m.regs[0] = 0x4200
                m.step(dec(mod, [0xDD, 0x38]))       # fnstsw [rax]
                self.assertEqual(m.memory.read(0x4200, 2), 0)
                m.step(dec(mod, [0xDB, 0xE2]))       # fnclex
                m.step(dec(mod, [0x9B]))             # fwait
                m.step(dec(mod, [0xD9, 0xD0]))       # fnop

if __name__ == "__main__":
    unittest.main()
