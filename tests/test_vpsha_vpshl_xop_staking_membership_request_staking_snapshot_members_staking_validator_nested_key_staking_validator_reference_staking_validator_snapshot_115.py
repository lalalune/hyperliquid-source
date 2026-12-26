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


CASES = {op: [0x8F, 0xE9, 0x70, opc, 0xC2] for op, opc in
         [("vpshlb", 0x94), ("vpshlw", 0x95), ("vpshld", 0x96),
          ("vpshlq", 0x97), ("vpshab", 0x98), ("vpshaw", 0x99),
          ("vpshad", 0x9A), ("vpshaq", 0x9B)]}
BITS = {"b": 8, "w": 16, "d": 32, "q": 64}


def pack(vals, bits):
    value = 0
    for i, v in enumerate(vals):
        value |= (v & ((1 << bits) - 1)) << (bits * i)
    return value


def lanes(value, bits):
    return [(value >> (bits * i)) & ((1 << bits) - 1)
            for i in range(128 // bits)]


def expected(op, values, counts):
    bits = BITS[op[-1]]
    out = []
    for raw, count in zip(values, counts):
        raw &= (1 << bits) - 1
        if op[4] == "a":
            signed = raw - (1 << bits) if raw >> (bits - 1) else raw
            out.append((signed >> min(count, bits)) & ((1 << bits) - 1))
        else:
            out.append(0 if count >= bits else
                       (raw << count) & ((1 << bits) - 1))
    return out


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.b, ("x", 2))
                    self.assertEqual(row.cc, 1)
                    self.assertEqual(row.target, 0)
                    row = dec(mod, raw[:2] + [0xE8, raw[3], 0x00])
                    self.assertEqual((row.a, row.cc, row.target),
                                     (("x", 0), 2, 1))
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x8F, 0x49, 0x30, 0x98, 0xC2])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 8), ("x", 10), 9))

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, raw in CASES.items():
                    bits = BITS[op[-1]]
                    n = 128 // bits
                    sign = 1 << (bits - 1)
                    values = [sign, sign - 1, (1 << bits) - 1, 1,
                              0x55, sign | 0x11, 3, sign | 1][:n]
                    values = (values * n)[:n]
                    counts = [1, 2, bits, 0, bits - 1, bits + 5,
                              3, 255][:n]
                    counts = (counts * n)[:n]
                    m = run(mod, raw, {1: pack(counts, bits),
                                       2: pack(values, bits)})
                    self.assertEqual(lanes(m.xmm[0], bits),
                                     expected(op, values, counts), op)
                m = run(mod, CASES["vpshab"],
                        {1: pack([1, 8, 0, 2] * 4, 8),
                         2: pack([0x80, 0x80, 0x7F, 0xFF] * 4, 8)})
                self.assertEqual(lanes(m.xmm[0], 8),
                                 [0xC0, 0xFF, 0x7F, 0xFF] * 4)
                m = run(mod, CASES["vpshlb"],
                        {1: pack([1, 8, 7, 0] * 4, 8),
                         2: pack([0x81, 0xFF, 0x03, 0x55] * 4, 8)})
                self.assertEqual(lanes(m.xmm[0], 8),
                                 [0x02, 0x00, 0x80, 0x55] * 4)
                for raw, xmm, mem in (
                        ([0x8F, 0xE9, 0x70, 0x98, 0x00],
                         {1: pack([1, 8, 0, 2] * 4, 8)},
                         pack([0x80, 0x80, 0x7F, 0xFF] * 4, 8)),
                        ([0x8F, 0xE9, 0xE8, 0x98, 0x00],
                         {2: pack([0x80, 0x80, 0x7F, 0xFF] * 4, 8)},
                         pack([1, 8, 0, 2] * 4, 8))):
                    machine = mod.Machine.__new__(mod.Machine)
                    machine.regs = [0] * 16
                    machine.xmm = [0] * 16
                    machine.memory = FakeMemory()
                    machine.intercepts = {}
                    machine.cf = machine.zf = machine.sf = False
                    machine.of = machine.pf = machine.af = False
                    for index, value in xmm.items():
                        machine.xmm[index] = value
                    machine.memory.write(0x1000, 16, mem)
                    machine.regs[0] = 0x1000
                    machine.step(dec(mod, raw))
                    self.assertEqual(lanes(machine.xmm[0], 8),
                                     [0xC0, 0xFF, 0x7F, 0xFF] * 4)

if __name__ == "__main__":
    unittest.main()
