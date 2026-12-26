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


CASES = {'vpaddsb': [197, 241, 236, 194], 'vpaddsw': [197, 241, 237, 194], 'vpaddusb': [197, 241, 220, 194], 'vpaddusw': [197, 241, 221, 194]}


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
                def pack(vals, bits):
                    return sum((v & ((1 << bits) - 1)) << (bits * i)
                               for i, v in enumerate(vals))
                # signed byte saturation, both signs
                a = [100, -100, 127, -128, 50, -50, 0, 120,
                     -120, 1, -1, 64, -64, 10, -10, 127]
                b = [100, -100, 1, -1, 50, -50, 0, 10,
                     -10, -1, 1, 64, -64, -20, 20, -127]
                m = run(mod, CASES["vpaddsb"],
                        {1: pack(a, 8), 2: pack(b, 8)})
                self.assertEqual(
                    lanes(m.xmm[0], 8),
                    [127, 128, 127, 128, 100, 156, 0, 127,
                     128, 0, 0, 127, 128, 246, 10, 0])
                # signed word saturation, both signs
                a = [30000, -30000, 32767, -32768,
                     1000, -1000, 0, 32700]
                b = [30000, -30000, 1, -1, 1000, -1000, 0, -100]
                m = run(mod, CASES["vpaddsw"],
                        {1: pack(a, 16), 2: pack(b, 16)})
                self.assertEqual(
                    lanes(m.xmm[0], 16),
                    [32767, 32768, 32767, 32768,
                     2000, 63536, 0, 32600])
                # unsigned byte saturation at 255
                a = [200, 255, 0, 100, 128, 10, 250, 1,
                     0, 255, 200, 50, 90, 0, 1, 254]
                b = [100, 1, 0, 100, 128, 20, 10, 254,
                     5, 0, 55, 205, 165, 255, 255, 1]
                m = run(mod, CASES["vpaddusb"],
                        {1: pack(a, 8), 2: pack(b, 8)})
                self.assertEqual(
                    lanes(m.xmm[0], 8),
                    [255, 255, 0, 200, 255, 30, 255, 255,
                     5, 255, 255, 255, 255, 255, 255, 255])
                # unsigned word saturation at 65535
                a = [60000, 65535, 0, 1000, 32768, 10, 65000, 1]
                b = [10000, 1, 0, 1000, 32768, 20, 1000, 65534]
                m = run(mod, CASES["vpaddusw"],
                        {1: pack(a, 16), 2: pack(b, 16)})
                self.assertEqual(
                    lanes(m.xmm[0], 16),
                    [65535, 65535, 0, 2000, 65535, 30, 65535, 65535])
                # three-byte VEX form decodes the same
                row = dec(mod, [0xC4, 0xE1, 0x71, 0xEC, 0xC2])
                self.assertEqual((row.op, row.cc), ("vpaddsb", 1))
                # memory source: zeroed memory leaves lanes unchanged
                a = [100, 156, 127, 128, 50, 206, 0, 120,
                     136, 1, 255, 64, 192, 10, 246, 127]
                m = run(mod, [0xC5, 0xF1, 0xEC, 0x02],
                        {1: pack(a, 8)}, regs={2: 0x1000})
                self.assertEqual(lanes(m.xmm[0], 8), a)

if __name__ == "__main__":
    unittest.main()
