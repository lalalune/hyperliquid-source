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


CASES = {'vdpps': [196, 227, 113, 64, 194, 241], 'vdppd': [196, 227, 113, 65, 194, 51], 'vpclmulqdq': [196, 227, 113, 68, 194, 17]}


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
                # vdpps imm 0xF1: only lane 0 multiplied
                # (1.5 * 2.0 = 3.0), all dest lanes written
                a = int.from_bytes(struct.pack(
                    "<4f", 1.5, 100.0, 100.0, 100.0), "little")
                b = int.from_bytes(struct.pack(
                    "<4f", 2.0, 100.0, 100.0, 100.0), "little")
                m = run(mod, CASES["vdpps"], {1: a, 2: b})
                self.assertEqual(
                    struct.unpack("<4f", m.xmm[0].to_bytes(
                        16, "little")), (3.0, 3.0, 3.0, 3.0))
                # vdppd imm 0x33: both lanes multiplied
                # (1.5*2 + 0.5*4 = 5.0), both dest written
                a = int.from_bytes(struct.pack(
                    "<2d", 1.5, 0.5), "little")
                b = int.from_bytes(struct.pack(
                    "<2d", 2.0, 4.0), "little")
                m = run(mod, CASES["vdppd"], {1: a, 2: b})
                self.assertEqual(
                    struct.unpack("<2d", m.xmm[0].to_bytes(
                        16, "little")), (5.0, 5.0))
                # vpclmulqdq imm 0x11: high halves,
                # (x^3 + 1) carryless-times (x^2 + x)
                # = x^5 + x^4 + x^2 + x = 0b110110
                m = run(mod, CASES["vpclmulqdq"],
                        {1: 0b1001 << 64, 2: 0b0110 << 64})
                self.assertEqual(m.xmm[0], 0b110110)

if __name__ == "__main__":
    unittest.main()
