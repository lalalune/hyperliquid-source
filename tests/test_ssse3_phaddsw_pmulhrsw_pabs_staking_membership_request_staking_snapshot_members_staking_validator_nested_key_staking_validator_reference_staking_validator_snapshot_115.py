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
# Expected results verified on SSSE3 hardware, including
# saturation at -32768/32767 and abs of the most negative lane.
CASES = {'phaddsw': ([102, 15, 56, 3, 193], 170142481574296737806799935721724477440, 170142481574297946751066274414356086784, 255214371576817300336518528734109794304), 'pmulhrsw': ([102, 15, 56, 11, 193], 170142481574296737806799935721724477440, 170142481574297946751066274414356086784, 170136640240333303940464122959690186752), 'pabsb': ([102, 15, 56, 28, 193], 170142481574296737806799935721724477440, 170142481574297946751066274414356086784, 170142481574297946732692713834591305728), 'pabsw': ([102, 15, 56, 29, 193], 170142481574296737806799935721724477440, 170142481574297946751066274414356086784, 170142481574297946732620656240553377792), 'pabsd': ([102, 15, 56, 30, 193], 170142481574296737806799935721724477440, 170142481574297946751066274414356086784, 170139885425868679245019414688960593920)}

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


class Ssse3RestTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: before, 1: source})
                    self.assertEqual(m.xmm[0], after)

if __name__ == "__main__":
    unittest.main()
