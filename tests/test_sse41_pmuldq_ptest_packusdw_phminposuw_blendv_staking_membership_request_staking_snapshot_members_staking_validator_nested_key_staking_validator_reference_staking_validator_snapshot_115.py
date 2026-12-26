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
CASES = {'pmuldq': ([102, 15, 56, 40, 193], 237684487505899524646097649668, 396140812682002152444336799736, 340282366920938463260460422620963143648), 'ptest': ([102, 15, 56, 23, 193], 237684487505899524646097649668, 396140812682002152444336799736, 237684487505899524646097649668), 'packusdw': ([102, 15, 56, 43, 193], 237684487505899524646097649668, 396140812682002152444336799736, 25961959670111704466543397086363652), 'phminposuw': ([102, 15, 56, 65, 193], 0, 396140812682002152444336799736, 196608), 'pblendvb': ([102, 15, 56, 20, 193], 11958001723312776984377915907904569728, 41362427191743139026751447860679676176, 10789734930019126073159980567231594768), 'blendvps': ([102, 15, 56, 21, 193], 11958001723312776984377915907904569728, 41362427191743139026751447860679676176, 11958001723312776984377915907904569728), 'blendvpd': ([102, 15, 56, 22, 193], 11958001723312776984377915907904569728, 41362427191743139026751447860679676176, 11958001723312776984377915907904569728)}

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


class Sse41MiscTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: before, 1: source})
                    self.assertEqual(m.xmm[0], after)

    def test_ptest_flags(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # dest & src != 0 -> ZF=0; ~dest & src != 0 -> CF=0
                m = run(mod, [0x66, 0x0F, 0x38, 0x17, 0xC1],
                        {0: 0x0F0F, 1: 0x00FF})
                self.assertFalse(m.zf)
                self.assertFalse(m.cf)
                # disjoint -> ZF=1, CF=0
                m = run(mod, [0x66, 0x0F, 0x38, 0x17, 0xC1],
                        {0: 0x0F0F, 1: 0xF0F0})
                self.assertTrue(m.zf)
                self.assertFalse(m.cf)
                # src subset of dest -> ZF=0, CF=1
                m = run(mod, [0x66, 0x0F, 0x38, 0x17, 0xC1],
                        {0: 0xFFFF, 1: 0x00FF})
                self.assertFalse(m.zf)
                self.assertTrue(m.cf)

if __name__ == "__main__":
    unittest.main()
