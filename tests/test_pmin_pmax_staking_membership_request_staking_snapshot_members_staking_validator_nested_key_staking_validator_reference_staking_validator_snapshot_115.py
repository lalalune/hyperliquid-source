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
SKIP = {}
ENC = {
    "pminsb": [0x66, 0x0F, 0x38, 0x38, 0xC1],
    "pminsd": [0x66, 0x0F, 0x38, 0x39, 0xC1],
    "pminuw": [0x66, 0x0F, 0x38, 0x3A, 0xC1],
    "pminud": [0x66, 0x0F, 0x38, 0x3B, 0xC1],
    "pmaxsb": [0x66, 0x0F, 0x38, 0x3C, 0xC1],
    "pmaxsd": [0x66, 0x0F, 0x38, 0x3D, 0xC1],
    "pmaxuw": [0x66, 0x0F, 0x38, 0x3E, 0xC1],
    "pmaxud": [0x66, 0x0F, 0x38, 0x3F, 0xC1],
}
LEFT = 0x9B8A7968574635241302F1E0CFBEAD9C
RIGHT = 0xA1AEBBC8D5E2EFFC091623303D4A5764
# Expected results verified on SSE4.1 hardware.
EXPECTED = {
    "pminsb": 0x9B8ABBC8D5E2EFFC0902F1E0CFBEAD9C,
    "pmaxsb": 0xA1AE796857463524131623303D4A5764,
    "pminuw": 0x9B8A796857463524091623303D4A5764,
    "pmaxuw": 0xA1AEBBC8D5E2EFFC1302F1E0CFBEAD9C,
    "pminsd": 0x9B8A7968D5E2EFFC09162330CFBEAD9C,
    "pmaxsd": 0xA1AEBBC8574635241302F1E03D4A5764,
    "pminud": 0x9B8A796857463524091623303D4A5764,
    "pmaxud": 0xA1AEBBC8D5E2EFFC1302F1E0CFBEAD9C,
}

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
    def active(self, op):
        return [m for m in MODS if op not in SKIP.get(m.__name__, [])]

    def test_decode_and_step(self):
        for op, raw in ENC.items():
            for mod in self.active(op):
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)
                    m = run(mod, raw, {0: LEFT, 1: RIGHT})
                    self.assertEqual(m.xmm[0], EXPECTED[op])

    def test_memory_source(self):
        for mod in self.active("pmaxud"):
            with self.subTest(mod=mod.__name__):
                machine = run(mod, [0x66, 0x0F, 0x38, 0x3F, 0x00],
                              {0: LEFT}, {0: 0x1000})
                machine.memory.write(0x1000, 16, RIGHT)
                machine.step(dec(mod, [0x66, 0x0F, 0x38, 0x3F, 0x00]))
                self.assertEqual(machine.xmm[0], EXPECTED["pmaxud"])

if __name__ == "__main__":
    unittest.main()
