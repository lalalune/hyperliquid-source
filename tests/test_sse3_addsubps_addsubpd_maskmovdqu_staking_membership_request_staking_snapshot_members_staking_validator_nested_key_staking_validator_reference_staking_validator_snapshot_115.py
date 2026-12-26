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
CASES = {'addsubps': ([242, 15, 208, 193], 87895201241684229935587961939909672960, 85735205748011485687928662073142149120, 87978277991391772957978202380610568192), 'addsubpd': ([102, 15, 208, 193], 85343187315307694320963603507791790080, 85091360917668755180960452662431580160, 85356168057454031390034648273638129664), 'maskmovdqu': ([102, 15, 247, 193], 233521881452978977217833579116266430880, 338955745175174744480397009804700090496, 233521881452978977217833579116266430880)}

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


class AddsubMaskmovTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: before, 1: source})
                    self.assertEqual(m.xmm[0], after)

    def test_maskmovdqu_memory(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x66, 0x0F, 0xF7, 0xC1],
                        {0: 233521881452978977217833579116266430880, 1: 338955745175174744480397009804700090496}, regs={7: 0x4000})
                expected = bytes(
                    (233521881452978977217833579116266430880 >> (8 * i)) & 0xFF
                    if (338955745175174744480397009804700090496 >> (8 * i)) & 0x80 else 0
                    for i in range(16))
                self.assertEqual(m.memory.bytes_at(0x4000, 16), expected)

if __name__ == "__main__":
    unittest.main()
