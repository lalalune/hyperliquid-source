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


# dest xmm0, src1 xmm1 (vvvv), src2 xmm2 (r/m), accumulator xmm3
# (is4); assembler verified, e.g. vpmacsww = 8f e8 70 95 c2 30
CASES = {'vpmacsww': [0x8F, 0xE8, 0x70, 0x95, 0xC2, 0x30],
         'vpmacswd': [0x8F, 0xE8, 0x70, 0x96, 0xC2, 0x30],
         'vpmacsdql': [0x8F, 0xE8, 0x70, 0x97, 0xC2, 0x30],
         'vpmacsdqh': [0x8F, 0xE8, 0x70, 0x9F, 0xC2, 0x30],
         'vpmacsdd': [0x8F, 0xE8, 0x70, 0x9E, 0xC2, 0x30]}


def pack(values, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(values))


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
                    self.assertEqual(row.target, 3)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Extended: vpmacsww xmm8,xmm9,xmm10,xmm11
                row = dec(mod, [0x8F, 0x48, 0x30, 0x95, 0xC2, 0xB0])
                self.assertEqual((row.a, row.b, row.cc, row.target),
                                 (("x", 8), ("x", 10), 9, 11))
                # Memory src2 decodes, accumulator still is4.
                row = dec(mod, [0x8F, 0xE8, 0x70, 0x95, 0x00, 0x30])
                self.assertEqual((row.op, row.cc, row.target),
                                 ("vpmacsww", 1, 3))
                self.assertNotEqual(row.b[0], "x")
                # is4 low nibble must be zero.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0x8F, 0xE8, 0x70, 0x95, 0xC2, 0x31])

    def test_execute(self):
        i16max, i16min = 32767, -32768
        i32max, i32min = 2147483647, -2147483648
        i64max, i64min = 9223372036854775807, -9223372036854775808
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASES['vpmacsww'],
                        {1: pack([2, -3, 1000, -1000, 32767, -32768, 0, 5], 2),
                         2: pack([3, 4, 100, 100, 2, 2, 999, -5], 2),
                         3: pack([1, 1, 0, 0, 0, 0, 7, 10], 2)})
                self.assertEqual(m.xmm[0], pack(
                    [7, -11, 100000, -100000, 65534, -65536, 7, -15], 2))
                # Odd words are ignored (sentinel 999).
                m = run(mod, CASES['vpmacswd'],
                        {1: pack([2, 999, -3, 999, 1000, 999, -1000, 999], 2),
                         2: pack([3, 999, 4, 999, 100, 999, 100, 999], 2),
                         3: pack([1, 1, i32max, i32min], 4)})
                self.assertEqual(m.xmm[0],
                                 pack([7, -11, 100000 + i32max, -100000 + i32min], 4))
                m = run(mod, CASES['vpmacsdd'],
                        {1: pack([2, -3, 100000, -100000], 4),
                         2: pack([3, 4, 100000, 100000], 4),
                         3: pack([1, 1, 0, 0], 4)})
                self.assertEqual(m.xmm[0],
                                 pack([7, -11, 10000000000, -10000000000], 4))
                # Low doublewords only; wrapping below the signed range.
                m = run(mod, CASES['vpmacsdql'],
                        {1: pack([2, 999, -3, 999], 4),
                         2: pack([3, 999, 4, 999], 4),
                         3: pack([1, i64min], 8)})
                self.assertEqual(m.xmm[0], pack([7, i64min - 12], 8))
                # High doublewords only; wrapping above the signed range.
                m = run(mod, CASES['vpmacsdqh'],
                        {1: pack([999, 2, 999, 100000], 4),
                         2: pack([999, 3, 999, 100000], 4),
                         3: pack([1, i64max], 8)})
                self.assertEqual(m.xmm[0], pack([7, i64max + 10000000000], 8))
                # Memory src2.
                m = run(mod, [0x8F, 0xE8, 0x70, 0x95, 0x00, 0x30],
                        {1: pack([2] * 8, 2), 3: pack([1] * 8, 2)},
                        {0: 0x1000}, {0x1000: pack([3] * 8, 2)})
                self.assertEqual(m.xmm[0], pack([7] * 8, 2))
                # Extended registers execute.
                m = run(mod, [0x8F, 0x48, 0x30, 0x95, 0xC2, 0xB0],
                        {9: pack([2] * 8, 2), 10: pack([3] * 8, 2),
                         11: pack([1] * 8, 2)})
                self.assertEqual(m.xmm[8], pack([7] * 8, 2))

if __name__ == "__main__":
    unittest.main()
