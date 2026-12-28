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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0xFF] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vsqrtss xmm1{k2}, xmm2, xmm3 (merging / zeroing)
BASE = [0x62, 0xF1, 0x6E, 0x0A, 0x51, 0xCB]
ZERO = [0x62, 0xF1, 0x6E, 0x8A, 0x51, 0xCB]
HIGH = [0x62, 0x51, 0x2E, 0x0E, 0x51, 0xCB]  # xmm9{k6}, xmm10, xmm11
MEM = [0x62, 0xF1, 0x6E, 0x0A, 0x51, 0x08]  # [rax]
MEM4 = [0x62, 0xF1, 0x6E, 0x0A, 0x51, 0x48, 0x01]  # [rax+4]
SIB = [0x62, 0xB1, 0x6E, 0x0B, 0x51, 0x0C, 0x01]  # {k3} [rcx+r8]
SELF1 = [0x62, 0xF1, 0x6E, 0x0A, 0x51, 0xD3]  # dest = src1 (xmm2)
SELF2 = [0x62, 0xF1, 0x6E, 0x0A, 0x51, 0xDB]  # dest = src2 (xmm3)


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFFFFFF) << (32 * lane)
    return result


PRESET = pack([0xA0000000, 0xA1111111, 0xA2222222, 0xA3333333])
SRC1 = pack([0x11111111, 0x22222222, 0x33333333, 0x44444444])
UPPER = [0x22222222, 0x33333333, 0x44444444]
SRC2 = pack([0x40800000, 0xCAFEBABE, 0x12345678, 0xDEADBEEF])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vsqrtss", ("x", 1), ("x", 3), 2 << 12 | 2 << 5, 6, 16))
                self.assertEqual(dec(mod, ZERO).cc, 1 << 15 | 2 << 12 | 2 << 5)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 6 << 12 | 10 << 5))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12 | 2 << 5))
                row = dec(mod, MEM4)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 4, False), 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12 | 2 << 5))
                row = dec(mod, [0x62, 0xD1, 0x6E, 0x0A, 0x51, 0xCC])
                self.assertEqual(row.b, ("x", 12))
                for raw in ([0x62, 0xF1, 0x6E, 0x08, 0x51, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x88, 0x51, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x1A, 0x51, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x1A, 0x51, 0x08],
                            [0x62, 0xF1, 0x6E, 0x2A, 0x51, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x4A, 0x51, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x6A, 0x51, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x02, 0x51, 0xCB],
                            [0x62, 0xF1, 0x77, 0x02, 0x51, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0x51, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x51, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0A, 0x51, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x0A, 0x51, 0xCB],
                            [0x62, 0xF1, 0x6A, 0x0A, 0x51, 0xCB],
                            [0x62, 0xF0, 0x6E, 0x0A, 0x51, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0x51, 0xCB],
                            [0x62, 0xF3, 0x6E, 0x0A, 0x51, 0xCB],
                            [0x62, 0xE1, 0x6E, 0x0A, 0x51, 0xCB],
                            [0x62, 0xB1, 0x6E, 0x0A, 0x51, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0x50, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0x52, 0xCB],
                            [0x62, 0xF5, 0x6E, 0x0A, 0x51, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6E, 0x0A, 0x51, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6E, 0x0A, 0x51, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask, low in ((0, 0xA0000000), (1, 0x40000000),
                                  (2, 0xA0000000), (3, 0x40000000),
                                  (0xFFFF, 0x40000000)):
                    m = run(mod, BASE, {1: PRESET, 2: SRC1, 3: SRC2}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack([low] + UPPER), mask)
                for mask, low in ((0, 0), (1, 0x40000000), (2, 0)):
                    m = run(mod, ZERO, {1: PRESET, 2: SRC1, 3: SRC2}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack([low] + UPPER), mask)
                for value, root in ((0x80000000, 0x80000000),
                                    (0x40000000, 0x3FB504F3),
                                    (0xBF800000, 0xFFC00000),
                                    (0x7F800000, 0x7F800000),
                                    (0x7FA00000, 0x7FE00000),
                                    (0x7F800001, 0x7FC00001),
                                    (0xFF800001, 0xFFC00001),
                                    (0x00000001, 0x1A3504F3),
                                    (0x7F7FFFFF, 0x5F7FFFFF),
                                    (0x7149F2CA, 0x58635FA9),
                                    (0x00000000, 0x00000000)):
                    m = run(mod, BASE, {1: PRESET, 2: SRC1, 3: value}, k={2: 1})
                    self.assertEqual(m.xmm[1], pack([root] + UPPER), hex(value))
                m = run(mod, HIGH, {9: PRESET, 10: SRC1, 11: SRC2}, k={6: 1})
                self.assertEqual(m.xmm[9], pack([0x40000000] + UPPER))
                m = run(mod, SELF1, {2: SRC1, 3: SRC2}, k={2: 0})
                self.assertEqual(m.xmm[2], SRC1)
                m = run(mod, SELF2, {2: SRC1, 3: SRC2}, k={2: 1})
                self.assertEqual(m.xmm[3], pack([0x40000000] + UPPER))
                m = run(mod, MEM, {1: PRESET, 2: SRC1}, regs={0: 0x1000},
                        mem={0x1000: SRC2}, k={2: 1})
                self.assertEqual(m.xmm[1], pack([0x40000000] + UPPER))


if __name__ == "__main__":
    unittest.main()
