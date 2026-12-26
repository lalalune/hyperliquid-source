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


def pack(lanes, size):
    return sum((lane & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, lane in enumerate(lanes))

# XOP: op xmm0, xmm1, xmm2, imm8 (src1 in XOP.vvvv); the imm8
# predicate differs per op so all eight predicates are covered.
# Verified with as/objdump (8f e8 70 cc c2 02 etc.).
CASES = {'vpcomb': [143, 232, 112, 204, 194, 2],
         'vpcomw': [143, 232, 112, 205, 194, 4],
         'vpcomd': [143, 232, 112, 206, 194, 5],
         'vpcomq': [143, 232, 112, 207, 194, 3],
         'vpcomub': [143, 232, 112, 236, 194, 0],
         'vpcomuw': [143, 232, 112, 237, 194, 1],
         'vpcomud': [143, 232, 112, 238, 194, 6],
         'vpcomuq': [143, 232, 112, 239, 194, 7]}
# Extended: xmm8, xmm9, xmm10, same predicate.
EXT = {op: [143, 72, 48, raw[3], 194, raw[5]]
       for op, raw in CASES.items()}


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
                    self.assertEqual(row.target, raw[5])
                    self.assertEqual(row.width, 16)
                    row = dec(mod, EXT[op])
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 8), ("x", 10), 9))
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                raw = CASES['vpcomb']
                # Memory source decodes as m operand.
                self.assertEqual(dec(mod, raw[:4] + [0, 2]).b[0], "m")
                # L=1, W=1 and pp!=00 are not this XOP form.
                for bad in (raw[2] | 4, raw[2] | 128, raw[2] | 1):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, [raw[0], raw[1], bad] + raw[3:])
                # XOP map must be 8.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [raw[0], raw[1] | 1] + raw[2:])
                # Predicate imm8 reserved bits must be zero.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, raw[:5] + [8])
                # Neighbouring opcode 0xCB is not vpcom*.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, raw[:3] + [203] + raw[4:])

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # vpcomb gt, signed bytes: -1>1 and -128>-127
                # are false, 127>-128 true.
                m = run(mod, CASES['vpcomb'],
                        {1: pack([2, 1, -1, -128, 5, 5, 0, 127]
                                 + [10] * 8, 1),
                         2: pack([1, 2, 1, -127, 5, 4, 0, -128]
                                 + [9] * 8, 1)})
                self.assertEqual(m.xmm[0], pack(
                    [-1, 0, 0, 0, 0, -1, 0, -1] + [-1] * 8, 1))
                # vpcomub lt, unsigned bytes: 255<1 is false.
                m = run(mod, CASES['vpcomub'],
                        {1: pack([255, 1, 0, 200] + [7] * 12, 1),
                         2: pack([1, 255, 0, 199] + [8] * 12, 1)})
                self.assertEqual(m.xmm[0], pack(
                    [0, -1, 0, 0] + [-1] * 12, 1))
                # vpcomw eq / vpcomd neq / vpcomq ge (signed).
                m = run(mod, CASES['vpcomw'],
                        {1: pack([3, -3, 0, 32767, -32768, 9, 9, 9], 2),
                         2: pack([3, 3, 0, -32768, -32768, 8, 9, 10], 2)})
                self.assertEqual(m.xmm[0],
                                 pack([-1, 0, -1, 0, -1, 0, -1, 0], 2))
                m = run(mod, CASES['vpcomd'],
                        {1: pack([1, -1, 0, 2147483647], 4),
                         2: pack([1, 1, 0, -2147483648], 4)})
                self.assertEqual(m.xmm[0], pack([0, -1, 0, -1], 4))
                m = run(mod, CASES['vpcomq'],
                        {1: pack([-1, 5], 8), 2: pack([1, 5], 8)})
                self.assertEqual(m.xmm[0], pack([0, -1], 8))
                # vpcomuw le unsigned, vpcomud false, vpcomuq true.
                m = run(mod, CASES['vpcomuw'],
                        {1: pack([65535, 2, 3, 4, 5, 6, 7, 8], 2),
                         2: pack([1, 2, 4, 3, 5, 6, 7, 9], 2)})
                self.assertEqual(m.xmm[0], pack(
                    [0, -1, -1, 0, -1, -1, -1, -1], 2))
                m = run(mod, CASES['vpcomud'], {1: (1 << 128) - 1,
                                                2: 0})
                self.assertEqual(m.xmm[0], 0)
                m = run(mod, CASES['vpcomuq'], {1: 0, 2: 0})
                self.assertEqual(m.xmm[0], (1 << 128) - 1)
                # Memory source and extended registers execute.
                m = run(mod, CASES['vpcomd'][:4] + [0, 5],
                        {1: pack([1, 2, 3, 4], 4)}, {0: 0x1000},
                        {0x1000: pack([1, 9, 3, 9], 4)})
                self.assertEqual(m.xmm[0], pack([0, -1, 0, -1], 4))
                m = run(mod, EXT['vpcomb'],
                        {9: pack([2] * 16, 1), 10: pack([1] * 16, 1)})
                self.assertEqual(m.xmm[8], (1 << 128) - 1)

if __name__ == "__main__":
    unittest.main()
