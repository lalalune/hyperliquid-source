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
CASES = {'pmovzxbw': ([102, 15, 56, 48, 193], 0, 9295287798237888641, 664634201227432671396355903619858561), 'pmovzxbd': ([102, 15, 56, 49, 193], 0, 9295287798237888641, 158456329714001669909314011265), 'pmovzxbq': ([102, 15, 56, 50, 193], 0, 9295287798237888641, 129), 'pmovzxwd': ([102, 15, 56, 51, 193], 0, 9295287798237888641, 2616351611308310210423410468585601), 'pmovzxwq': ([102, 15, 56, 52, 193], 0, 9295287798237888641, 14130205960461516537985), 'pmovzxdq': ([102, 15, 56, 53, 193], 0, 9295287798237888641, 39922957100123967755023941761)}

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


class PmovzxTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: before, 1: source})
                    self.assertEqual(m.xmm[0], after)

if __name__ == "__main__":
    unittest.main()
