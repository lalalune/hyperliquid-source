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


def pd(low, high):
    return (struct.unpack("<Q", struct.pack("<d", low))[0]
            | struct.unpack("<Q", struct.pack("<d", high))[0] << 64)

class Fma3PdTests(unittest.TestCase):
    def test_decode(self):
        cases = {"vfmadd132pd": 0x98, "vfmadd213pd": 0xA8,
                 "vfmadd231pd": 0xB8, "vfmsub132pd": 0x9A,
                 "vfmsub213pd": 0xAA, "vfmsub231pd": 0xBA}
        for op, opcode in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    raw = [0xC4, 0xE2, 0xF1, opcode, 0xC2]
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        # dest xmm0 = (2, 3), vvvv xmm1 = (10, 20), rm xmm2 = (5, 7)
        expected = {0x98: (20.0, 41.0), 0xA8: (25.0, 67.0),
                    0xB8: (52.0, 143.0), 0x9A: (0.0, 1.0),
                    0xAA: (15.0, 53.0), 0xBA: (48.0, 137.0)}
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for opcode, want in expected.items():
                    m = run(mod, [0xC4, 0xE2, 0xF1, opcode, 0xC2],
                            {0: pd(2.0, 3.0), 1: pd(10.0, 20.0),
                             2: pd(5.0, 7.0)})
                    self.assertEqual(m.xmm[0], pd(*want))

if __name__ == "__main__":
    unittest.main()
