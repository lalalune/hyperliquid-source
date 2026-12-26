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
    "pabsb": [0x66, 0x0F, 0x38, 0x1C, 0xC1],
    "pabsw": [0x66, 0x0F, 0x38, 0x1D, 0xC1],
    "pabsd": [0x66, 0x0F, 0x38, 0x1E, 0xC1],
    "pmuldq": [0x66, 0x0F, 0x38, 0x28, 0xC1],
    "pcmpeqq": [0x66, 0x0F, 0x38, 0x29, 0xC1],
    "packusdw": [0x66, 0x0F, 0x38, 0x2B, 0xC1],
    "pmulld": [0x66, 0x0F, 0x38, 0x40, 0xC1],
    "ptest": [0x66, 0x0F, 0x38, 0x17, 0xC1],
}
LEFT = 0x9B8A7968574635241302F1E0CFBEAD9C
RIGHT = 0xA1AEBBC8D5E2EFFC091623303D4A5764
# Expected results verified on SSE4.1 hardware.
EXPECTED = {
    "pabsb": 0x5F5245382B1E1104091623303D4A5764,
    "pabsw": 0x5E5244382A1E1004091623303D4A5764,
    "pabsd": 0x5E5144382A1D1004091623303D4A5764,
    "pmuldq": 0xF1A492DE5280EB70F4726C034E93D4F0,
    "pcmpeqq": 0,
    "packusdw": 0x00000000FFFFFFFF0000FFFFFFFF0000,
    "pmulld": 0x978DD1405280EB70A0DEFA004E93D4F0,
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


class Sse41MiscTests(unittest.TestCase):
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
                    if op == "ptest":
                        self.assertEqual(m.xmm[0], LEFT)
                        self.assertFalse(m.zf)
                        self.assertFalse(m.cf)
                    else:
                        self.assertEqual(m.xmm[0], EXPECTED[op])

    def test_pcmpeqq_equal_and_ptest_flags(self):
        for mod in self.active("pcmpeqq"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, ENC["pcmpeqq"], {0: LEFT, 1: LEFT})
                self.assertEqual(m.xmm[0], (1 << 128) - 1)
        for mod in self.active("ptest"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, ENC["ptest"], {0: LEFT, 1: LEFT})
                self.assertFalse(m.zf)
                self.assertTrue(m.cf)
                m = run(mod, ENC["ptest"], {0: 0, 1: RIGHT})
                self.assertTrue(m.zf)
                self.assertFalse(m.cf)

if __name__ == "__main__":
    unittest.main()
