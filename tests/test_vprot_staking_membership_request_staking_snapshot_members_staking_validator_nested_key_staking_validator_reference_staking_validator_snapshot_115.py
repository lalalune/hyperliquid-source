import pathlib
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


def run(mod, raw, xmm, regs=None, mem=None):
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
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# W=0: dest xmm0, source xmm2 (r/m), count xmm1 (XOP.vvvv)
CASES = {'vprotb': [143, 233, 112, 144, 194],
         'vprotw': [143, 233, 112, 145, 194],
         'vprotd': [143, 233, 112, 146, 194],
         'vprotq': [143, 233, 112, 147, 194]}


def pack(lanes, size):
    value = 0
    for i, lane in enumerate(lanes):
        value |= lane << (8 * size * i)
    return value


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
                    # W=1: source xmm1 (vvvv), count xmm2 (r/m).
                    w1 = dec(mod, raw[:2] + [240] + raw[3:])
                    self.assertEqual((w1.a, w1.b, w1.cc, w1.target),
                                     (("x", 0), ("x", 2), 1, 1))
                    # Memory r/m in both W positions.
                    self.assertEqual(dec(mod, raw[:-1] + [0]).op, op)
                    self.assertEqual(
                        dec(mod, raw[:2] + [240] + raw[3:-1] + [0]).op, op)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Extended: vprotq xmm8, xmm10, xmm9.
                row = dec(mod, [143, 73, 48, 147, 194])
                self.assertEqual((row.a, row.b, row.cc, row.target),
                                 (("x", 8), ("x", 10), 9, 0))
                # L=1 and pp != 00 are #UD for XOP vprot.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [143, 233, 116, 144, 194])
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [143, 233, 113, 144, 194])

    def test_execute(self):
        # (op, source, counts, expected); counts include
        # negative (rotate right), over-width (modulo) and
        # garbage above the low count byte (ignored).
        cases = [
            ("vprotb",
             pack([0x81, 0x81, 0x81, 0x5A] + [0] * 12, 1),
             pack([1, 0xFF, 9, 0] + [0] * 12, 1),
             pack([0x03, 0xC0, 0x03, 0x5A] + [0] * 12, 1)),
            ("vprotw",
             pack([0x8001, 0x8001, 0x1234] + [0] * 5, 2),
             pack([0xFF01, 0xFFFF, 17] + [0] * 5, 2),
             pack([0x0003, 0xC000, 0x2468] + [0] * 5, 2)),
            ("vprotd",
             pack([0x80000001, 0x80000001, 0x12345678, 0], 4),
             pack([0xFFFFFF01, 0x123456FF, 33, 0], 4),
             pack([0x00000003, 0xC0000000, 0x2468ACF0, 0], 4)),
            ("vprotq",
             pack([0x8000000000000001, 0x8000000000000001], 8),
             pack([0xFFFFFFFFFFFFFF01, 0xFF], 8),
             pack([0x0000000000000003, 0xC000000000000000], 8)),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, src, counts, expected in cases:
                    # W=0: source xmm2, count xmm1.
                    m = run(mod, CASES[op], {1: counts, 2: src})
                    self.assertEqual(m.xmm[0], expected, op)
                    # W=1: source xmm1, count xmm2.
                    raw = CASES[op][:2] + [240] + CASES[op][3:]
                    m = run(mod, raw, {1: src, 2: counts})
                    self.assertEqual(m.xmm[0], expected, op + " W1")
                op, src, counts, expected = cases[0]
                # W=0 memory source, W=1 memory count.
                m = run(mod, CASES[op][:-1] + [0], {1: counts},
                        {0: 0x1000}, {0x1000: src})
                self.assertEqual(m.xmm[0], expected, "mem src")
                raw = CASES[op][:2] + [240] + CASES[op][3:-1] + [0]
                m = run(mod, raw, {1: src}, {0: 0x1000},
                        {0x1000: counts})
                self.assertEqual(m.xmm[0], expected, "mem count")
                # Extended registers execute: vprotq xmm8,xmm10,xmm9.
                m = run(mod, [143, 73, 48, 147, 194],
                        {9: pack([1, 0xFF], 8),
                         10: pack([0x8000000000000001] * 2, 8)})
                self.assertEqual(
                    m.xmm[8],
                    pack([3, 0xC000000000000000], 8))

if __name__ == "__main__":
    unittest.main()
