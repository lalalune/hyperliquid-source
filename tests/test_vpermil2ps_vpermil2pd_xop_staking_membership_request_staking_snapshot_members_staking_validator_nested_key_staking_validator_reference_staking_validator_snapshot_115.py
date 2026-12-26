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


# vpermil2ps xmm0, xmm1, xmm2, xmm3, 0 / vpermil2pd xmm0, xmm1,
# xmm2, xmm3, 2 (assembler verified)
CASES = {'vpermil2ps': [0xC4, 0xE3, 0x71, 0x48, 0xC2, 0x30],
         'vpermil2pd': [0xC4, 0xE3, 0x71, 0x49, 0xC2, 0x32]}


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
                    self.assertEqual(row.target, raw[5])
                    # extended registers, selector xmm11, m2z 1
                    raw3 = [0xC4, 0x43, 0x31, raw[3], 0xC2, 0xB1]
                    row = dec(mod, raw3)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 8))
                    self.assertEqual(row.b, ("x", 10))
                    self.assertEqual(row.cc, 9)
                    self.assertEqual(row.target, 0xB1)
                    # memory src2 (W=0): vpermil2pd xmm0, xmm1,
                    # [rax], xmm3, 3
                    row = dec(mod, [0xC4, 0xE3, 0x71, 0x49, 0x00, 0x33])
                    self.assertEqual(row.op, "vpermil2pd")
                    self.assertNotEqual(row.b[0], "x")
                    self.assertEqual(row.target, 0x33)
                    # memory selector (W=1, stored in target
                    # bit 2): vpermil2ps xmm0, xmm1, xmm2, [rax], 0
                    row = dec(mod, [0xC4, 0xE3, 0xF1, 0x48, 0x00, 0x20])
                    self.assertEqual(row.op, "vpermil2ps")
                    self.assertNotEqual(row.b[0], "x")
                    self.assertEqual(row.target, 0x24)

    def test_execute(self):
        full = (1 << 128) - 1
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # ps m2z=0: selectors pick src1[2], src2[1],
                # src1[0], src2[3]; M bits set but m2z 0X keeps
                first = pack32([10, 11, 12, 13])
                second = pack32([20, 21, 22, 23])
                selector = pack32([2 | 8, 4 | 1, 0, 4 | 3 | 8])
                m = run(mod, CASES["vpermil2ps"],
                        {0: full, 1: first, 2: second, 3: selector})
                self.assertEqual(m.xmm[0], pack32([12, 21, 10, 23]))
                # m2z=2 zeroes M=1 lanes, m2z=3 zeroes M=0 lanes
                raw = CASES["vpermil2ps"][:5] + [0x32]
                m = run(mod, raw, {0: full, 1: first, 2: second,
                                   3: selector})
                self.assertEqual(m.xmm[0], pack32([0, 21, 10, 0]))
                raw = CASES["vpermil2ps"][:5] + [0x33]
                m = run(mod, raw, {0: full, 1: first, 2: second,
                                   3: selector})
                self.assertEqual(m.xmm[0], pack32([12, 0, 0, 23]))
                # pd m2z=2: low picks src2[0] with M=1 (zeroed),
                # high picks src1[0] with M=0 (kept); Sel in
                # selector bits 2:1
                first = 100 | 101 << 64
                second = 200 | 201 << 64
                selector = (4 | 8) | (0 << 64)
                m = run(mod, CASES["vpermil2pd"],
                        {0: full, 1: first, 2: second, 3: selector})
                self.assertEqual(m.xmm[0], 100 << 64)
                # pd m2z=0, Sel 3 = src2[1], Sel 1 = src1[1]
                raw = CASES["vpermil2pd"][:5] + [0x30]
                selector = 6 | 2 << 64
                m = run(mod, raw, {0: full, 1: first, 2: second,
                                   3: selector})
                self.assertEqual(m.xmm[0], 201 | 101 << 64)
                # memory src2 (W=0) and memory selector (W=1)
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [full] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = False
                machine.pf = machine.af = False
                machine.xmm[1] = pack32([10, 11, 12, 13])
                machine.xmm[3] = pack32([4, 5, 6, 7])
                machine.memory.write(0, 16, pack32([20, 21, 22, 23]))
                machine.step(dec(mod, [0xC4, 0xE3, 0x71, 0x48,
                                       0x00, 0x30]))
                self.assertEqual(machine.xmm[0],
                                 pack32([20, 21, 22, 23]))
                machine.xmm[2] = pack32([20, 21, 22, 23])
                machine.memory.write(0, 16, pack32([3, 2, 1, 0]))
                machine.step(dec(mod, [0xC4, 0xE3, 0xF1, 0x48,
                                       0x00, 0x20]))
                self.assertEqual(machine.xmm[0],
                                 pack32([13, 12, 11, 10]))

if __name__ == "__main__":
    unittest.main()
