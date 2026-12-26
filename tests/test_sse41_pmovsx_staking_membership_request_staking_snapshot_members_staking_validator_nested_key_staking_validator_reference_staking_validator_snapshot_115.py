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
# Expected results verified on SSE4.1 hardware.
CASES = {'pmovsxbw': ([102, 15, 56, 32, 193], 0, 9295287798237888641, 339622945140829911437825543199650807681), 'pmovsxbd': ([102, 15, 56, 33, 193], 0, 9295287798237888641, 237684487505899524637507714945), 'pmovsxbq': ([102, 15, 56, 34, 193], 0, 9295287798237888641, 18446744073709551489), 'pmovsxwd': ([102, 15, 56, 35, 193], 0, 9295287798237888641, 340279790975691236945956500345907576961), 'pmovsxwq': ([102, 15, 56, 36, 193], 0, 9295287798237888641, 14130205960461516537985), 'pmovsxdq': ([102, 15, 56, 37, 193], 0, 9295287798237888641, 340282366881633258049234237593248202881)}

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


class PmovsxTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: before, 1: source})
                    self.assertEqual(m.xmm[0], after)

if __name__ == "__main__":
    unittest.main()
