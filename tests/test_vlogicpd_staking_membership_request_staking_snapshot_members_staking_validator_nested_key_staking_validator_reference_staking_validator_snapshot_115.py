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


def run(mod, raw, xmm, regs=None, mem=None):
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
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# Two-byte VEX: op xmm0, xmm1, xmm2 (src1 in VEX.vvvv).
CASES = {'vandpd': [197, 241, 84, 194],
         'vandnps': [197, 240, 85, 194],
         'vandnpd': [197, 241, 85, 194],
         'vorpd': [197, 241, 86, 194]}
# Three-byte VEX extended: xmm8, xmm9, xmm10.
EXT = {'vandpd': [196, 65, 49, 84, 194],
       'vandnps': [196, 65, 48, 85, 194],
       'vandnpd': [196, 65, 49, 85, 194],
       'vorpd': [196, 65, 49, 86, 194]}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.b, ("x", 2))
                    self.assertEqual(row.cc, 1)
                    self.assertEqual(dec(mod, raw[:-1] + [0]).op, op)
                    row = dec(mod, EXT[op])
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 8), ("x", 10), 9))

    def test_execute(self):
        left = 0xFF00FF00FF00FF00F0F0F0F00F0F0F0F
        right = 0x0FF00FF00FF00FF0FFFF0000FFFF0000
        mask = (1 << 128) - 1
        expected = {
            "vandpd": left & right,
            "vandnps": (~left & mask) & right,
            "vandnpd": (~left & mask) & right,
            "vorpd": left | right,
        }
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, raw in CASES.items():
                    m = run(mod, raw, {0: mask, 1: left, 2: right})
                    self.assertEqual(m.xmm[0], expected[op], op)
                    self.assertEqual(m.xmm[1], left, op + " src1 kept")
                    m = run(mod, raw[:-1] + [0], {0: mask, 1: left},
                            {0: 0x1000}, {0x1000: right})
                    self.assertEqual(m.xmm[0], expected[op], op + " mem")
                    m = run(mod, EXT[op], {9: left, 10: right})
                    self.assertEqual(m.xmm[8], expected[op], op + " ext")

if __name__ == "__main__":
    unittest.main()
