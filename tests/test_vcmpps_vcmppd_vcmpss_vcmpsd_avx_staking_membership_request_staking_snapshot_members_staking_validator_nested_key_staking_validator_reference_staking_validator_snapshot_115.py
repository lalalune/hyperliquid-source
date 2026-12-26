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


# dest xmm0, first source xmm1 (vvvv), second source xmm2, imm8
# predicate: vcmpps LT_OS, vcmppd LE_OS, vcmpss EQ_OQ, vcmpsd UNORD_Q
CASES = {'vcmpps': [197, 240, 194, 194, 1], 'vcmppd': [197, 241, 194, 194, 2],
         'vcmpss': [197, 242, 194, 194, 0], 'vcmpsd': [197, 243, 194, 194, 3]}


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def pack32(values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))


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
                    self.assertEqual(row.target, raw[4])
                    # three-byte VEX (map 1): xmm8, xmm9, xmm10
                    pp = raw[1] & 3
                    raw3 = [0xC4, 0x41, 0x30 | pp, 0xC2, 0xC2, raw[4]]
                    row = dec(mod, raw3)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 8))
                    self.assertEqual(row.b, ("x", 10))
                    self.assertEqual(row.cc, 9)
                    self.assertEqual(row.target, raw[4])
                    # memory second source decodes as memory operand
                    row = dec(mod, raw[:3] + [0x00, raw[4]])
                    self.assertEqual(row.op, op)
                    self.assertNotEqual(row.b[0], "x")
                    self.assertEqual(row.target, raw[4])

    def test_execute(self):
        full = (1 << 128) - 1
        nan32 = 0x7FC00000
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # vcmpps LT_OS: [1,2,3,NaN] < [2,2,2,1]
                first = pack32([f32(1.0), f32(2.0), f32(3.0), nan32])
                second = pack32([f32(2.0), f32(2.0), f32(2.0), f32(1.0)])
                m = run(mod, CASES["vcmpps"], {0: full, 1: first, 2: second})
                self.assertEqual(m.xmm[0], pack32([0xFFFFFFFF, 0, 0, 0]))
                # NEQ_UQ (4), ORD_Q (7), EQ_UQ (8), TRUE_Q (15),
                # FALSE_Q (11), NLT_US (5) on the same lanes
                for pred, lanes in ((4, [1, 0, 1, 1]), (7, [1, 1, 1, 0]),
                                    (8, [0, 1, 0, 1]), (15, [1, 1, 1, 1]),
                                    (11, [0, 0, 0, 0]), (5, [0, 1, 1, 1]),
                                    (12, [1, 0, 1, 0]), (31, [1, 1, 1, 1])):
                    raw = CASES["vcmpps"][:4] + [pred]
                    m = run(mod, raw, {0: full, 1: first, 2: second})
                    self.assertEqual(
                        m.xmm[0],
                        pack32([0xFFFFFFFF if lane else 0 for lane in lanes]),
                        pred)
                # vcmppd LE_OS: [1.5, NaN] <= [1.5, 1.0]
                first = f64(1.5) | 0x7FF8000000000000 << 64
                second = f64(1.5) | f64(1.0) << 64
                m = run(mod, CASES["vcmppd"], {0: full, 1: first, 2: second})
                self.assertEqual(m.xmm[0], (1 << 64) - 1)
                # vcmpss EQ_OQ: low lane mask, upper bits from src1
                upper = 0xA5A5A5A55A5A5A5A12345678 << 32
                first = f32(1.0) | upper
                m = run(mod, CASES["vcmpss"],
                        {0: full, 1: first, 2: f32(1.0) | full << 32 & full})
                self.assertEqual(m.xmm[0], upper | 0xFFFFFFFF)
                # NEQ_OQ (12) against NaN is false, upper preserved
                raw = CASES["vcmpss"][:4] + [12]
                m = run(mod, raw, {0: full, 1: first, 2: nan32})
                self.assertEqual(m.xmm[0], upper)
                # vcmpsd UNORD_Q: low qword mask, upper from src1
                upper = 0xDEADBEEFCAFEBABE << 64
                first = 0x7FF8000000000000 | upper
                m = run(mod, CASES["vcmpsd"],
                        {0: full, 1: first, 2: f64(1.0)})
                self.assertEqual(m.xmm[0], upper | (1 << 64) - 1)
                # memory second source: vcmpps xmm0, xmm1, [rax], 1
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [full] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = False
                machine.pf = machine.af = False
                machine.xmm[1] = pack32([f32(1.0)] * 4)
                machine.memory.write(0, 16, pack32([f32(2.0)] * 4))
                machine.step(dec(mod, [0xC5, 0xF0, 0xC2, 0x00, 0x01]))
                self.assertEqual(machine.xmm[0], full)
                # extended registers via three-byte VEX, EQ_OQ
                first = pack32([f32(1.0), f32(2.0), f32(3.0), f32(4.0)])
                m = run(mod, [0xC4, 0x41, 0x30, 0xC2, 0xC2, 0x00],
                        {8: full, 9: first, 10: first})
                self.assertEqual(m.xmm[8], full)

if __name__ == "__main__":
    unittest.main()
