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


CASES = {'vpsadbw': [197, 241, 246, 194], 'vpmuludq': [197, 241, 244, 194]}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    raw3 = [0xC4, 0xE1, 0x71, raw[2], 0xC2]
                    self.assertEqual(dec(mod, raw3).op, op)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # vpsadbw: low half |0-(1..8)| sums to 36,
                # high half |255-0| x8 = 2040, rest zero
                a = 0xFFFFFFFFFFFFFFFF << 64
                b = 0x0807060504030201
                m = run(mod, CASES["vpsadbw"], {1: a, 2: b})
                self.assertEqual(m.xmm[0], 36 | 2040 << 64)
                # vpsadbw: identical sources give zero
                m = run(mod, CASES["vpsadbw"], {1: b, 2: b})
                self.assertEqual(m.xmm[0], 0)
                # vpmuludq: low 32 bits only, junk high
                # doublewords of each lane ignored
                a = (0xDEADBEEF_FFFFFFFF
                     | 0x12345678_80000000 << 64)
                b = 2 | 3 << 64
                m = run(mod, CASES["vpmuludq"], {1: a, 2: b})
                self.assertEqual(m.xmm[0],
                                 0x1FFFFFFFE | 0x180000000 << 64)
                # vpmuludq: zero factor gives zero
                m = run(mod, CASES["vpmuludq"], {1: a, 2: 0})
                self.assertEqual(m.xmm[0], 0)

if __name__ == "__main__":
    unittest.main()
