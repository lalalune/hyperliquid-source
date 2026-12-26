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


# vshufps xmm0, xmm1, xmm2, imm8 / vshufpd xmm0, xmm1, xmm2, imm8
CASES = {"vshufps": [0xC5, 0xF0, 0xC6, 0xC2, 0x1B],
         "vshufpd": [0xC5, 0xF1, 0xC6, 0xC2, 0x01]}


def lanes(value, bits):
    return [(value >> (bits * i)) & ((1 << bits) - 1)
            for i in range(128 // bits)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.target, raw[4])
                    self.assertEqual(row.cc, 1)
                    # three-byte VEX (map 1) form of the same op
                    pp = raw[1] & 3
                    raw3 = [0xC4, 0xE1, 0x70 | pp, 0xC6, 0xC2, raw[4]]
                    row3 = dec(mod, raw3)
                    self.assertEqual(row3.op, op)
                    self.assertEqual(row3.target, raw[4])

    def test_execute(self):
        a32 = 10 | 11 << 32 | 12 << 64 | 13 << 96
        b32 = 20 | 21 << 32 | 22 << 64 | 23 << 96
        a64 = 100 | 101 << 64
        b64 = 200 | 201 << 64
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # imm8 0x1B: a[3], a[2], b[1], b[0]
                m = run(mod, CASES["vshufps"], {1: a32, 2: b32})
                self.assertEqual(lanes(m.xmm[0], 32), [13, 12, 21, 20])
                # imm8 0xE4: a[0], a[1], b[2], b[3]
                raw = CASES["vshufps"][:4] + [0xE4]
                m = run(mod, raw, {1: a32, 2: b32})
                self.assertEqual(lanes(m.xmm[0], 32), [10, 11, 22, 23])
                # imm8 0x00: a[0], a[0], b[0], b[0]
                raw = CASES["vshufps"][:4] + [0x00]
                m = run(mod, raw, {1: a32, 2: b32})
                self.assertEqual(lanes(m.xmm[0], 32), [10, 10, 20, 20])
                for imm, want in [(0, [100, 200]), (1, [101, 200]),
                                  (2, [100, 201]), (3, [101, 201]),
                                  (0xFD, [101, 200])]:
                    raw = CASES["vshufpd"][:4] + [imm]
                    m = run(mod, raw, {1: a64, 2: b64})
                    self.assertEqual(lanes(m.xmm[0], 64), want)

if __name__ == "__main__":
    unittest.main()
