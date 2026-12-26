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


CASES = {'vmovmskps': [197, 248, 80, 194], 'vmovmskpd': [197, 249, 80, 194],
         'vpmovmskb': [197, 249, 215, 194]}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("r", 0))
                    self.assertEqual(row.b, ("x", 2))
                    # three-byte VEX (map 1) form, r8d from xmm9
                    pp = raw[1] & 3
                    raw3 = [0xC4, 0x41, 0x78 | pp, raw[2], 0xC1]
                    row = dec(mod, raw3)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("r", 8))
                    self.assertEqual(row.b, ("x", 9))
                    # memory source is not encodable (#UD)
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw[:3] + [0x00])

    def test_execute(self):
        full = (1 << 64) - 1
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                src = (0x80000000 | 0x7FFFFFFF << 32
                       | 0xFFFFFFFF << 64 | 0x80000001 << 96)
                m = run(mod, CASES["vmovmskps"], {2: src},
                        regs={0: full})
                self.assertEqual(m.regs[0], 0b1101)
                m = run(mod, CASES["vmovmskps"], {2: 0},
                        regs={0: full})
                self.assertEqual(m.regs[0], 0)
                m = run(mod, CASES["vmovmskps"],
                        {2: (1 << 128) - 1}, regs={0: full})
                self.assertEqual(m.regs[0], 0b1111)
                src = 0x8000000000000000 | 0x7FFFFFFFFFFFFFFF << 64
                m = run(mod, CASES["vmovmskpd"], {2: src},
                        regs={0: full})
                self.assertEqual(m.regs[0], 0b01)
                src = 0x7FFFFFFFFFFFFFFF | 0x8000000000000000 << 64
                m = run(mod, CASES["vmovmskpd"], {2: src},
                        regs={0: full})
                self.assertEqual(m.regs[0], 0b10)
                src = 0x80 | 0xFF << 16 | 0x80 << 56 | 0xFF << 120
                m = run(mod, CASES["vpmovmskb"], {2: src},
                        regs={0: full})
                self.assertEqual(m.regs[0],
                                 1 | 1 << 2 | 1 << 7 | 1 << 15)
                m = run(mod, CASES["vpmovmskb"],
                        {2: (1 << 128) - 1}, regs={0: full})
                self.assertEqual(m.regs[0], 0xFFFF)
                # extended registers via three-byte VEX
                src = (0x80000000 | 0x7FFFFFFF << 32
                       | 0xFFFFFFFF << 64 | 0x80000001 << 96)
                m = run(mod, [0xC4, 0x41, 0x78, 0x50, 0xC1],
                        {9: src}, regs={8: full})
                self.assertEqual(m.regs[8], 0b1101)

if __name__ == "__main__":
    unittest.main()
