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


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]

class Fma3PsTests(unittest.TestCase):
    def test_decode(self):
        cases = {"vfmadd132ps": [0xC4, 0xE2, 0x71, 0x98, 0xC2],
                 "vfmadd213ps": [0xC4, 0xE2, 0x71, 0xA8, 0xC2],
                 "vfmadd231ps": [0xC4, 0xE2, 0x71, 0xB8, 0xC2],
                 "vfmsub132ps": [0xC4, 0xE2, 0x71, 0x9A, 0xC2],
                 "vfmsub213ps": [0xC4, 0xE2, 0x71, 0xAA, 0xC2],
                 "vfmsub231ps": [0xC4, 0xE2, 0x71, 0xBA, 0xC2]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        # dest xmm0=2, vvvv xmm1=10, src3 xmm2=3 (exact values)
        expected = {"vfmadd132ps": (0x98, 16.0),
                    "vfmadd213ps": (0xA8, 23.0),
                    "vfmadd231ps": (0xB8, 32.0),
                    "vfmsub132ps": (0x9A, -4.0),
                    "vfmsub213ps": (0xAA, 17.0),
                    "vfmsub231ps": (0xBA, 28.0)}
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, (opcode, want) in expected.items():
                    m = run(mod, [0xC4, 0xE2, 0x71, opcode, 0xC2],
                            {0: f32(2.0) | f32(1.0) << 32,
                             1: f32(10.0) | f32(1.0) << 32,
                             2: f32(3.0) | f32(1.0) << 32})
                    self.assertEqual(m.xmm[0] & 0xFFFFFFFF, f32(want), op)
                    self.assertEqual(m.xmm[0] >> 32 & 0xFFFFFFFF,
                                     f32(2.0 if "add" in op else 0.0), op)

if __name__ == "__main__":
    unittest.main()
