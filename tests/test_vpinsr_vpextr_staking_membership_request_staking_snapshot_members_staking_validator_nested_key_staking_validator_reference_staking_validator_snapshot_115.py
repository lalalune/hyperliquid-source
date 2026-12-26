import pathlib
import struct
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


CASES = {'vpinsrb': [196, 227, 113, 32, 192, 3], 'vpinsrw': [197, 241, 196, 192, 3], 'vpinsrd': [196, 227, 113, 34, 192, 2], 'vpinsrq': [196, 227, 241, 34, 192, 1], 'vpextrb': [196, 227, 121, 20, 200, 3], 'vpextrw': [197, 249, 197, 193, 3], 'vpextrd': [196, 227, 121, 22, 200, 2], 'vpextrq': [196, 227, 249, 22, 200, 1]}


def lanes(value, bits):
    return [(value >> (bits * i)) & ((1 << bits) - 1)
            for i in range(128 // bits)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        base = int.from_bytes(bytes(range(16)), "little")
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASES["vpinsrb"], {1: base}, {0: 0xAB})
                self.assertEqual(m.xmm[0],
                                 base & ~(0xFF << 24) | 0xAB << 24)
                m = run(mod, CASES["vpinsrw"], {1: base}, {0: 0xBEEF})
                self.assertEqual(m.xmm[0],
                                 base & ~(0xFFFF << 48) | 0xBEEF << 48)
                m = run(mod, CASES["vpinsrd"], {1: base},
                        {0: 0xDEADBEEF})
                self.assertEqual(m.xmm[0], base & ~(0xFFFFFFFF << 64)
                                 | 0xDEADBEEF << 64)
                m = run(mod, CASES["vpinsrq"], {1: base},
                        {0: 0x1122334455667788})
                self.assertEqual(m.xmm[0], (base & ((1 << 64) - 1))
                                 | 0x1122334455667788 << 64)
                for op, want in (("vpextrb", 3), ("vpextrw", 0x0706),
                                 ("vpextrd", 0x0B0A0908),
                                 ("vpextrq", 0x0F0E0D0C0B0A0908)):
                    m = run(mod, CASES[op], {1: base},
                            {0: (1 << 64) - 1})
                    self.assertEqual(m.regs[0], want, op)

if __name__ == "__main__":
    unittest.main()
