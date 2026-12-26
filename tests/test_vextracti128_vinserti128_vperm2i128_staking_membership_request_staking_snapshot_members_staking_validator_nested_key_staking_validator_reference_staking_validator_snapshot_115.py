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


# vextracti128 xmm0, ymm1, 1 / vinserti128 ymm0, ymm1, xmm2, 1 /
# vperm2i128 ymm0, ymm1, ymm2, 0x31 (as/objdump verified).
CASES = {'vextracti128': [196, 227, 125, 57, 200, 1],
         'vinserti128': [196, 227, 117, 56, 194, 1],
         'vperm2i128': [196, 227, 117, 70, 194, 49]}
# Extended: xmm8/ymm9/xmm10 (extract imm 0, insert imm 0,
# perm imm 0x08 = zero low, high = src1 low).
EXT = {'vextracti128': [196, 67, 125, 57, 200, 0],
       'vinserti128': [196, 67, 53, 56, 194, 0],
       'vperm2i128': [196, 67, 53, 70, 194, 8]}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASES['vextracti128'])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ('vextracti128', ("x", 0), ("x", 1), 1))
                row = dec(mod, CASES['vinserti128'])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ('vinserti128', ("x", 0), ("x", 2), 17))
                row = dec(mod, CASES['vperm2i128'])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ('vperm2i128', ("x", 0), ("x", 2), 785))
                row = dec(mod, EXT['vextracti128'])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 8), ("x", 9), 0))
                row = dec(mod, EXT['vinserti128'])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 8), ("x", 10), 9))
                row = dec(mod, EXT['vperm2i128'])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 8), ("x", 10), 137))

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASES['vextracti128'], {1: (7 << 128) | 5})
                self.assertEqual(m.xmm[0], 7)
                m = run(mod, EXT['vextracti128'], {9: (7 << 128) | 5})
                self.assertEqual(m.xmm[8], 5)
                # extract to memory [rax], imm 1
                m = run(mod, [196, 227, 125, 57, 8, 1],
                        {1: (7 << 128) | 5}, {0: 0x1000})
                self.assertEqual(m.memory.read(0x1000, 16), 7)
                m = run(mod, CASES['vinserti128'],
                        {1: (2 << 128) | 1, 2: 9})
                self.assertEqual(m.xmm[0], (9 << 128) | 1)
                m = run(mod, EXT['vinserti128'],
                        {9: (2 << 128) | 1, 10: 9})
                self.assertEqual(m.xmm[8], (2 << 128) | 9)
                # insert from memory [rax], imm 1
                m = run(mod, [196, 227, 117, 56, 0, 1],
                        {1: (2 << 128) | 1}, {0: 0x1000}, {0x1000: 9})
                self.assertEqual(m.xmm[0], (9 << 128) | 1)
                # perm imm 0x31: low = src1 high, high = src2 high
                m = run(mod, CASES['vperm2i128'],
                        {1: (2 << 128) | 1, 2: (4 << 128) | 3})
                self.assertEqual(m.xmm[0], (4 << 128) | 2)
                # perm ext imm 0x08: low zeroed, high = src1 low
                m = run(mod, EXT['vperm2i128'],
                        {9: (2 << 128) | 1, 10: (4 << 128) | 3})
                self.assertEqual(m.xmm[8], 1 << 128)
                # perm from m256 [rax], imm 0x31
                m = run(mod, [196, 227, 117, 70, 0, 49],
                        {1: (2 << 128) | 1}, {0: 0x1000},
                        {0x1000: 3, 0x1010: 4})
                self.assertEqual(m.xmm[0], (4 << 128) | 2)

if __name__ == "__main__":
    unittest.main()
