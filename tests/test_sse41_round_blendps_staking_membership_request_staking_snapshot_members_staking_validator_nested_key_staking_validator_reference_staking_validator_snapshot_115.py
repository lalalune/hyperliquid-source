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
# Expected results verified on SSE4.1 hardware: nearest-even
# ties (1.5->2, 2.5->2), floor, ceil, truncate, scalar forms
# preserving the upper destination lanes, blend imm 0b1010.
CASES = {'roundps': ([102, 15, 58, 8, 193, 0], 0, 255344698041819330459137867507090587648, 255211775210510888239932098028568051712), 'roundpd': ([102, 15, 58, 9, 193, 1], 0, 255137006115940946091670049714633860710, 255211775190703847602138137992626176000), 'roundss': ([102, 15, 58, 10, 193, 2], 86067512747151142787365012100229365760, 1066192077, 86067512747151142787365012100211539968), 'roundsd': ([102, 15, 58, 11, 193, 3], 85236745229707730354577883908112646144, 13834607695319426662, 85236745229707730363787182196131889152), 'blendps': ([102, 15, 58, 12, 193, 10], 85735205748011485687928662073142149120, 87895201241684229935587961939909672960, 87895201241161973981514442136409341952)}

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


class RoundBlendTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: before, 1: source})
                    self.assertEqual(m.xmm[0], after)

if __name__ == "__main__":
    unittest.main()
