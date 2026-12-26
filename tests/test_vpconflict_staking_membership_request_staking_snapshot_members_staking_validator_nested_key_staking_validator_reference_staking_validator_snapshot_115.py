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


# dest xmm1, r/m xmm3
CASES = {'vpconflictd': [0x62, 0xF2, 0x7D, 0x08, 0xC4, 0xCB],
         'vpconflictq': [0x62, 0xF2, 0xFD, 0x08, 0xC4, 0xCB]}


def dwords(a, b, c, d):
    return a | b << 32 | c << 64 | d << 96


def qwords(lo, hi):
    return hi << 64 | lo


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.size, 6)
                    # L'L!=00, pp!=66, wrong map, writemask,
                    # zeroing, broadcast, vvvv!=1111 and
                    # R' extension are not modelled.
                    for bad in ([0x62, 0xF2, raw[2], 0x28, 0xC4, 0xCB],
                                [0x62, 0xF2, raw[2] & 0xFC, 0x08, 0xC4, 0xCB],
                                [0x62, 0xF3, raw[2], 0x08, 0xC4, 0xCB],
                                [0x62, 0xF2, raw[2], 0x0A, 0xC4, 0xCB],
                                [0x62, 0xF2, raw[2], 0x88, 0xC4, 0xCB],
                                [0x62, 0xF2, raw[2], 0x18, 0xC4, 0xCB],
                                [0x62, 0xF2, raw[2] & 0xF7, 0x08, 0xC4, 0xCB],
                                [0x62, 0xE2, raw[2], 0x08, 0xC4, 0xCB]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0x52, 0x7D, 0x08, 0xC4, 0xCB])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.b, ("x", 11))
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0xC4, 0x08])
                self.assertEqual(row.b[0], "m")

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # dwords [5,5,5,7] -> [0,1,3,0]
                m = run(mod, CASES["vpconflictd"],
                        {1: (1 << 128) - 1, 3: dwords(5, 5, 5, 7)})
                self.assertEqual(m.xmm[1], dwords(0, 1, 3, 0))
                # All distinct, and sign-bit values compare
                # as whole elements.
                m = run(mod, CASES["vpconflictd"],
                        {3: dwords(1, 2, 3, 4)})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, CASES["vpconflictd"],
                        {3: dwords(0x80000000, 0, 0x80000000, 0)})
                self.assertEqual(m.xmm[1], dwords(0, 0, 1, 2))
                # qwords [9,9] -> [0,1]; distinct -> zero.
                m = run(mod, CASES["vpconflictq"],
                        {1: (1 << 128) - 1, 3: qwords(9, 9)})
                self.assertEqual(m.xmm[1], qwords(0, 1))
                m = run(mod, CASES["vpconflictq"],
                        {3: qwords(9, 10)})
                self.assertEqual(m.xmm[1], 0)
                # Memory r/m form (disp8 scaled by 16).
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0xC4, 0x48, 0x01],
                        {1: 0}, {0: 0x1000},
                        {0x1010: dwords(5, 5, 5, 7)})
                self.assertEqual(m.xmm[1], dwords(0, 1, 3, 0))
                # Extended registers execute; dest aliasing
                # the source still reads the old source.
                m = run(mod, [0x62, 0x52, 0x7D, 0x08, 0xC4, 0xCB],
                        {9: 0, 11: dwords(5, 5, 5, 7)})
                self.assertEqual(m.xmm[9], dwords(0, 1, 3, 0))
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0xC4, 0xC9],
                        {1: dwords(5, 5, 5, 7)})
                self.assertEqual(m.xmm[1], dwords(0, 1, 3, 0))

if __name__ == "__main__":
    unittest.main()
