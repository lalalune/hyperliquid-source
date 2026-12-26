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

class AvxFpTests(unittest.TestCase):
    def test_decode(self):
        cases = {"vmovaps": [0xC5, 0xF8, 0x28, 0xC1],
                 "vmovapd": [0xC5, 0xF9, 0x28, 0xC1],
                 "vxorps": [0xC5, 0xF0, 0x57, 0xC2],
                 "vxorpd": [0xC5, 0xF1, 0x57, 0xC2],
                 "vandps": [0xC5, 0xF0, 0x54, 0xC2],
                 "vorps": [0xC5, 0xF0, 0x56, 0xC2],
                 "vaddps": [0xC5, 0xF0, 0x58, 0xC2],
                 "vsubps": [0xC5, 0xF0, 0x5C, 0xC2],
                 "vmulps": [0xC5, 0xF0, 0x59, 0xC2]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0xC5, 0xF8, 0x28, 0xC1],
                        {1: 0x0123456789ABCDEF})
                self.assertEqual(m.xmm[0], 0x0123456789ABCDEF)
                m.xmm[1] = f32(1.5) | f32(2.0) << 32
                m.xmm[2] = f32(0.5) | f32(3.0) << 32
                m.step(dec(mod, [0xC5, 0xF0, 0x58, 0xC2]))
                self.assertEqual(m.xmm[0], f32(2.0) | f32(5.0) << 32)
                m.step(dec(mod, [0xC5, 0xF0, 0x5C, 0xC2]))
                self.assertEqual(m.xmm[0], f32(1.0) | f32(-1.0) << 32)
                m.step(dec(mod, [0xC5, 0xF0, 0x59, 0xC2]))
                self.assertEqual(m.xmm[0], f32(0.75) | f32(6.0) << 32)
                m.xmm[1] = 0xFF00FF00
                m.xmm[2] = 0x0FF00FF0
                m.step(dec(mod, [0xC5, 0xF0, 0x57, 0xC2]))
                self.assertEqual(m.xmm[0], 0xF0F0F0F0)
                m.step(dec(mod, [0xC5, 0xF0, 0x54, 0xC2]))
                self.assertEqual(m.xmm[0], 0x0F000F00)
                m.step(dec(mod, [0xC5, 0xF0, 0x56, 0xC2]))
                self.assertEqual(m.xmm[0], 0xFFF0FFF0)

if __name__ == "__main__":
    unittest.main()
