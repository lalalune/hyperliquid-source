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


CASES = {'vpacksswb': [197, 241, 99, 194], 'vpackssdw': [197, 241, 107, 194], 'vpackuswb': [197, 241, 103, 194]}


def lanes(value, bits):
    return [(value >> (bits * i)) & ((1 << bits) - 1)
            for i in range(128 // bits)]


def pack(vals, bits):
    value = 0
    for i, v in enumerate(vals):
        value |= (v & ((1 << bits) - 1)) << (bits * i)
    return value


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        a = pack([0, 127, 128, -128, -129, 32767, -32768, 100], 16)
        b = pack([255, 256, -1, -255, 64, -64, 1, -2], 16)
        c = pack([32768, -32769, 12345, -12345], 32)
        d = pack([2147483647, -2147483648, 32767, -32768], 32)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASES["vpacksswb"], {1: a, 2: b})
                self.assertEqual(lanes(m.xmm[0], 8),
                                 [0, 127, 127, 128, 128, 127, 128, 100,
                                  127, 127, 255, 128, 64, 192, 1, 254])
                m = run(mod, CASES["vpackuswb"], {1: a, 2: b})
                self.assertEqual(lanes(m.xmm[0], 8),
                                 [0, 127, 128, 0, 0, 255, 0, 100,
                                  255, 255, 0, 0, 64, 0, 1, 0])
                m = run(mod, CASES["vpackssdw"], {1: c, 2: d})
                self.assertEqual(lanes(m.xmm[0], 16),
                                 [32767, 32768, 12345, 53191,
                                  32767, 32768, 32767, 32768])
                # memory source form of vpacksswb
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [0] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = False
                machine.of = machine.pf = machine.af = False
                machine.regs[0] = 0x1000
                machine.xmm[1] = a
                machine.memory.write(0x1000, 16, b)
                machine.step(dec(mod, [0xC5, 0xF1, 0x63, 0x00]))
                self.assertEqual(lanes(machine.xmm[0], 8),
                                 [0, 127, 127, 128, 128, 127, 128, 100,
                                  127, 127, 255, 128, 64, 192, 1, 254])

if __name__ == "__main__":
    unittest.main()
