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
# Expected results verified on SSE4.1/PCLMULQDQ hardware.
CASES = {'pinsrb': ([102, 15, 58, 32, 193, 3], 41362427191743139026751447860679676176, 171, 41362427191743139026751447863229813008, 171), 'pinsrd': ([102, 15, 58, 34, 193, 2], 41362427191743139026751447860679676176, 3735928559, 41362427252271211193916736089707647248, 3735928559), 'pextrb': ([102, 15, 58, 20, 193, 5], 41362427191743139026751447860679676176, 0, 41362427191743139026751447860679676176, 21), 'pextrd': ([102, 15, 58, 22, 193, 1], 41362427191743139026751447860679676176, 0, 41362427191743139026751447860679676176, 387323156), 'extractps': ([102, 15, 58, 23, 193, 2], 41362427191743139026751447860679676176, 0, 41362427191743139026751447860679676176, 454695192), 'pclmulqdq': ([102, 15, 58, 68, 193, 0], 81985529216486895, 0, 98736594706892475656108650549414943, 0)}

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


class PinsrPextrTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, reg1, after, reg1_after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    xmm = {0: before, 1: 0x1111111111111111}
                    m = run(mod, raw, xmm, regs={1: reg1})
                    self.assertEqual(m.xmm[0], after)
                    self.assertEqual(m.regs[1], reg1_after)

if __name__ == "__main__":
    unittest.main()
