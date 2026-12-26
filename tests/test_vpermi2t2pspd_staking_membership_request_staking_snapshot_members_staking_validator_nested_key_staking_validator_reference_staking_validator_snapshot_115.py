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


# dest xmm1, src2 xmm2 (EVEX.vvvv), src3 xmm3
CASES = {
    "vpermi2ps": [0x62, 0xF2, 0x6D, 0x08, 0x77, 0xCB],
    "vpermi2pd": [0x62, 0xF2, 0xED, 0x08, 0x77, 0xCB],
    "vpermt2ps": [0x62, 0xF2, 0x6D, 0x08, 0x7F, 0xCB],
    "vpermt2pd": [0x62, 0xF2, 0xED, 0x08, 0x7F, 0xCB],
}


def pack32(lanes):
    return sum(v << (32 * i) for i, v in enumerate(lanes))


def pack64(lanes):
    return sum(v << (64 * i) for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual((row.a, row.b, row.target, row.size),
                                     (("x", 1), ("x", 3), 2, 6))
                    for bad in ([0x62, 0xF2, raw[2], 0x09, raw[4], 0xCB],
                                [0x62, 0xF2, raw[2], 0x88, raw[4], 0xCB],
                                [0x62, 0xF2, raw[2], 0x28, raw[4], 0xCB],
                                [0x62, 0xF2, raw[2], 0x18, raw[4], 0xCB],
                                [0x62, 0xF2, raw[2], 0x00, raw[4], 0xCB],
                                [0x62, 0xF3, raw[2], 0x08, raw[4], 0xCB],
                                [0x62, 0xE2, raw[2], 0x08, raw[4], 0xCB],
                                [0x62, 0xF2, raw[2] & 0xFE, 0x08, raw[4], 0xCB],
                                [0x62, 0xB2, raw[2], 0x08, raw[4], 0xCB]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
            with self.subTest(mod=mod.__name__):
                # R=0 / vvvv extension: dest xmm9, src2 xmm10.
                row = dec(mod, [0x62, 0x72, 0x2D, 0x08, 0x7F, 0xCB])
                self.assertEqual((row.a, row.b, row.target),
                                 (("x", 9), ("x", 3), 10))
                # Memory src3 and EVEX disp8 scaled by 16.
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x7F, 0x08])
                self.assertEqual(row.b[0], "m")
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x7F, 0x48, 0x01])
                self.assertEqual(row.b[4], 16)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # vpermt2ps: indices in dest (high bits ignored),
                # table is src2 then src3.
                m = run(mod, CASES["vpermt2ps"],
                        {1: pack32([8, 13, 7, 2]),
                         2: pack32([20, 21, 22, 23]),
                         3: pack32([30, 31, 32, 33])})
                self.assertEqual(m.xmm[1], pack32([20, 31, 33, 22]))
                # vpermi2ps: indices in src2, table is old dest
                # then src3.
                m = run(mod, CASES["vpermi2ps"],
                        {1: pack32([10, 11, 12, 13]),
                         2: pack32([1, 4, 6, 3]),
                         3: pack32([30, 31, 32, 33])})
                self.assertEqual(m.xmm[1], pack32([11, 30, 32, 13]))
                # vpermt2pd / vpermi2pd, qword lanes.
                m = run(mod, CASES["vpermt2pd"],
                        {1: pack64([4, 3]), 2: pack64([20, 21]),
                         3: pack64([30, 31])})
                self.assertEqual(m.xmm[1], pack64([20, 31]))
                m = run(mod, CASES["vpermi2pd"],
                        {1: pack64([10, 11]), 2: pack64([2, 1]),
                         3: pack64([30, 31])})
                self.assertEqual(m.xmm[1], pack64([30, 11]))
                # Memory src3.
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x7F, 0x08],
                        {1: pack32([4, 5, 6, 7]),
                         2: pack32([20, 21, 22, 23])},
                        {0: 0x1000},
                        {0x1000: pack32([30, 31, 32, 33])})
                self.assertEqual(m.xmm[1], pack32([30, 31, 32, 33]))


if __name__ == "__main__":
    unittest.main()
