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
CASES = {'pminsb': ([102, 15, 56, 56, 193], 171467795105569478620120838428887482497, 168814551850490396842410897922852782209, 171467815466278789738144820689798824065), 'pminsd': ([102, 15, 56, 57, 193], 171467795105569478620120838428887482497, 168814551850490396842410897922852782209, 171467795183563927594655220006289014913), 'pminuw': ([102, 15, 56, 58, 193], 171467795105569478620120838428887482497, 168814551850490396842410897922852782209, 168814531410858181701941754804656013441), 'pminud': ([102, 15, 56, 59, 193], 171467795105569478620120838428887482497, 168814551850490396842410897922852782209, 168814551772495947867876516345451249793), 'pmaxsb': ([102, 15, 56, 60, 193], 171467795105569478620120838428887482497, 168814551850490396842410897922852782209, 168814531489781085724386915661941440641), 'pmaxsd': ([102, 15, 56, 61, 193], 171467795105569478620120838428887482497, 168814551850490396842410897922852782209, 168814551772495947867876516345451249793), 'pmaxuw': ([102, 15, 56, 62, 193], 171467795105569478620120838428887482497, 168814551850490396842410897922852782209, 171467815545201693760589981547084251265), 'pmaxud': ([102, 15, 56, 63, 193], 171467795105569478620120838428887482497, 168814551850490396842410897922852782209, 171467795183563927594655220006289014913)}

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


class PminPmaxTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: before, 1: source})
                    self.assertEqual(m.xmm[0], after)

if __name__ == "__main__":
    unittest.main()
