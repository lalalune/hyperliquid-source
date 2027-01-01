"""OF is defined only for a masked rotate/shift count of 1 (Intel SDM).

For count > 1 OF is undefined: the handlers in quantities_price_map and re008_listener_chan must poison
OF to None, OF-reading raw condition codes 0/1/12/13/14/15 must Halt,
and pushf (where modelled) must Halt instead of pushing a definite OF.
Count 1 (including masked 65 -> 1) still defines OF; count 0 (including
masked 64 -> 0) leaves flags untouched.
"""
import importlib.util
import pathlib
import unittest

TOOLS = pathlib.Path(__file__).resolve().parent.parent / "tools"


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeMemory:
    def __init__(self):
        self.cells = {}

    def write(self, addr, width, value):
        self.cells[addr] = value

    def read(self, addr, width):
        return self.cells.get(addr, 0)


def machine(module):
    m = object.__new__(module.Machine)
    m.regs = [0] * 16
    m.regs[module.RSP] = 0x10000
    m.xmm = [0] * 16
    m.cf = m.zf = m.sf = m.pf = False
    m.of = True  # definite stale OF a count > 1 must not leave behind
    m.memory = FakeMemory()
    return m


def run(module, op, count):
    m = machine(module)
    m.regs[0] = 0x8000000000000001
    m.step(module.Insn(0x1000, 3, op, ("r", 0), ("i", count), width=8))
    return m


class ShiftOfUndefCountGt1(unittest.TestCase):
    CASES = [('quantities_price_map_115', ('rol','ror','rcl','rcr','shl','shr','sar','sal'), True), ('re008_listener_chan_115', ('rol','ror','shl','shr','sar'), False)]

    def test_count_gt1_poisons_of_and_halts_readers(self):
        for name, ops, pushf in self.CASES:
            module = load(name)
            for op in ops:
                with self.subTest(tool=name, op=op):
                    m = run(module, op, 2)
                    self.assertIsNone(m.of)
                    for code in (0, 1, 12, 13, 14, 15):
                        with self.assertRaises(module.Halt):
                            m.condition(code)
                    if pushf:
                        with self.assertRaises(module.Halt):
                            m.step(module.Insn(0x2000, 1, "pushf", width=8))

    def test_count1_and_masked_counts(self):
        for name, ops, pushf in self.CASES:
            module = load(name)
            for op in ops:
                with self.subTest(tool=name, op=op):
                    self.assertIsInstance(run(module, op, 1).of, bool)
                    self.assertIsInstance(run(module, op, 65).of, bool)
                    self.assertIs(run(module, op, 0).of, True)
                    self.assertIs(run(module, op, 64).of, True)
                    if pushf:
                        m = run(module, op, 1)
                        m.step(module.Insn(0x2000, 1, "pushf", width=8))


if __name__ == "__main__":
    unittest.main()
