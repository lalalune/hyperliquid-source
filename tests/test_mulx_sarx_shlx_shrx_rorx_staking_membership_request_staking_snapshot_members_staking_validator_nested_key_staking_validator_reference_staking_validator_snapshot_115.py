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


class Bmi2ShiftTests(unittest.TestCase):
    def test_decode(self):
        cases = {"mulx": [0xC4, 0xE2, 0xE3, 0xF6, 0xC1],
                 "sarx": [0xC4, 0xE2, 0xF2, 0xF7, 0xC3],
                 "shlx": [0xC4, 0xE2, 0xF1, 0xF7, 0xC3],
                 "shrx": [0xC4, 0xE2, 0xF3, 0xF7, 0xC3],
                 "rorx": [0xC4, 0xE3, 0xFB, 0xF0, 0xC3, 0x04]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # mulx hi=rax lo=rbx src=rcx, rdx=3, rcx=5
                m = run(mod, [0xC4, 0xE2, 0xE3, 0xF6, 0xC1], {},
                        regs={2: 3, 1: 5})
                self.assertEqual((m.regs[0], m.regs[3]), (0, 15))
                # sarx rax, rbx, rcx (count in rcx)
                m = run(mod, [0xC4, 0xE2, 0xF2, 0xF7, 0xC3], {},
                        regs={3: (1 << 64) - 16, 1: 2})
                self.assertEqual(m.regs[0], (1 << 64) - 4)
                m = run(mod, [0xC4, 0xE2, 0xF1, 0xF7, 0xC3], {},
                        regs={3: 3, 1: 4})
                self.assertEqual(m.regs[0], 0x30)
                m = run(mod, [0xC4, 0xE2, 0xF3, 0xF7, 0xC3], {},
                        regs={3: 0x30, 1: 4})
                self.assertEqual(m.regs[0], 3)
                m = run(mod, [0xC4, 0xE3, 0xFB, 0xF0, 0xC3, 0x04], {},
                        regs={3: 0x123})
                self.assertEqual(m.regs[0], 0x3000000000000012)
                self.assertFalse(m.cf)

if __name__ == "__main__":
    unittest.main()
