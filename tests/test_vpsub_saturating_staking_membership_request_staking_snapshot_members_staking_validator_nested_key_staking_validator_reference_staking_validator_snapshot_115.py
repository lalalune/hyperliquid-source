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


CASES = {'vpsubsb': [197, 241, 232, 194], 'vpsubsw': [197, 241, 233, 194], 'vpsubusb': [197, 241, 216, 194], 'vpsubusw': [197, 241, 217, 194]}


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
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # signed bytes: -128-1 saturates -128,
                # 127-(-1) saturates 127, 10-20=-10, -5-(-10)=5
                m = run(mod, CASES["vpsubsb"],
                        {1: 0x80 | 0x7F << 8 | 10 << 16 | 0xFB << 24,
                         2: 1 | 0xFF << 8 | 20 << 16 | 0xF6 << 24})
                self.assertEqual(lanes(m.xmm[0], 8)[:4],
                                 [0x80, 0x7F, 0xF6, 5])
                # signed words: -32768-1, 32767-(-1) saturate
                m = run(mod, CASES["vpsubsw"],
                        {1: 0x8000 | 0x7FFF << 16 | 100 << 32,
                         2: 1 | 0xFFFF << 16 | 200 << 32})
                self.assertEqual(lanes(m.xmm[0], 16)[:3],
                                 [0x8000, 0x7FFF, 0xFF9C])
                # unsigned bytes clamp at 0
                m = run(mod, CASES["vpsubusb"],
                        {1: 0 | 255 << 8 | 10 << 16 | 200 << 24,
                         2: 1 | 1 << 8 | 20 << 16 | 50 << 24})
                self.assertEqual(lanes(m.xmm[0], 8)[:4],
                                 [0, 254, 0, 150])
                # unsigned words clamp at 0
                m = run(mod, CASES["vpsubusw"],
                        {1: 0 | 0xFFFF << 16 | 100 << 32,
                         2: 1 | 1 << 16 | 200 << 32})
                self.assertEqual(lanes(m.xmm[0], 16)[:3],
                                 [0, 65534, 0])

if __name__ == "__main__":
    unittest.main()
