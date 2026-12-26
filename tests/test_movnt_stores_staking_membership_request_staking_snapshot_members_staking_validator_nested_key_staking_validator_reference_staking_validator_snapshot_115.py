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
VALUE = 0x9B8A7968574635241302F1E0CFBEAD9C
CASES = {
    "movntps": ([0x0F, 0x2B, 0x00], 16),
    "movntpd": ([0x66, 0x0F, 0x2B, 0x00], 16),
    "movntdq": ([0x66, 0x0F, 0xE7, 0x00], 16),
    "movntss": ([0xF3, 0x0F, 0x2B, 0x00], 4),
    "movntsd": ([0xF2, 0x0F, 0x2B, 0x00], 8),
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


class MovntTests(unittest.TestCase):
    def test_decode_and_store(self):
        for op, (raw, size) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.a[0], "m")
                    m = run(mod, raw, {0: VALUE}, {0: 0x1000})
                    self.assertEqual(m.memory.read(0x1000, size),
                                     VALUE & ((1 << (8 * size)) - 1))
                    self.assertEqual(m.memory.read(0x1000 + size, 16 - size), 0)

    def test_movnti(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                ins = dec(mod, [0x0F, 0xC3, 0x08])
                self.assertEqual(ins.op, "movnti")
                m = run(mod, [0x0F, 0xC3, 0x08], {}, {0: 0x1000, 1: 0xDEADBEEF})
                self.assertEqual(m.memory.read(0x1000, 4), 0xDEADBEEF)
                m = run(mod, [0x48, 0x0F, 0xC3, 0x08], {},
                        {0: 0x1000, 1: 0x1122334455667788})
                self.assertEqual(m.memory.read(0x1000, 8), 0x1122334455667788)

    def test_register_destination_rejected(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0x0F, 0x2B, 0xC1])

if __name__ == "__main__":
    unittest.main()
