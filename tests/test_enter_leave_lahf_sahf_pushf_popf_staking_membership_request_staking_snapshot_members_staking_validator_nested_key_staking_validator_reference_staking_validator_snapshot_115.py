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
CASES = {'enter': ([200, 16, 0, 0], 0, 0, 0), 'leave': ([201], 0, 0, 0), 'lahf': ([159], 0, 0, 0), 'sahf': ([158], 0, 0, 0), 'pushf': ([156], 0, 0, 0), 'popf': ([157], 0, 0, 0)}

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


class EnterLeaveFlagsTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: before, 1: source})
                    self.assertEqual(m.xmm[0], after)

    def test_enter_leave_lahf_sahf_pushf_popf(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # enter 0x10, 0 with rbp=0x3000, rsp=0x4000
                m = run(mod, [0xC8, 0x10, 0x00, 0x00], {0: 0},
                        regs={4: 0x4000, 5: 0x3000})
                self.assertEqual(m.memory.read(0x3FF8, 8), 0x3000)
                self.assertEqual(m.regs[5], 0x3FF8)
                self.assertEqual(m.regs[4], 0x3FE8)
                # leave restores rsp/rbp from the frame
                m.step(dec(mod, [0xC9]))
                self.assertEqual(m.regs[4], 0x4000)
                self.assertEqual(m.regs[5], 0x3000)
                # lahf/sahf round trip through AH
                m = run(mod, [0x9F], {0: 0}, regs={0: 0})
                m.sf = m.zf = m.cf = True
                m.af = m.pf = False
                m.step(dec(mod, [0x9F]))
                self.assertEqual(m.regs[0] >> 8 & 0xFF,
                                 0x80 | 0x40 | 0x02 | 0x01)
                m.sf = m.zf = m.cf = False
                m.step(dec(mod, [0x9E]))
                self.assertTrue(m.sf and m.zf and m.cf)
                self.assertFalse(m.af or m.pf)
                # pushf/popf round trip
                m = run(mod, [0x9C], {0: 0}, regs={4: 0x4000})
                m.cf = m.of = True
                m.zf = m.sf = m.pf = m.af = False
                m.step(dec(mod, [0x9C]))
                self.assertEqual(m.regs[4], 0x3FF0)
                self.assertEqual(m.memory.read(0x3FF0, 8) & 0x803,
                                 0x01 | 0x02 | 0x800)
                m.cf = m.of = False
                m.step(dec(mod, [0x9D]))
                self.assertTrue(m.cf and m.of)
                self.assertEqual(m.regs[4], 0x3FF8)

if __name__ == "__main__":
    unittest.main()
