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


# dest/acc xmm1, SRC1 xmm2 (vvvv), r/m xmm3
CASES = {'vpmadd52luq': [0xC4, 0xE2, 0xE9, 0xB4, 0xCB],
         'vpmadd52huq': [0xC4, 0xE2, 0xE9, 0xB5, 0xCB]}
MASK52 = (1 << 52) - 1


def qwords(lo, hi):
    return (hi & ((1 << 64) - 1)) << 64 | (lo & ((1 << 64) - 1))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.cc, 2)
                    self.assertEqual(row.size, 5)
                    # L=1, W=0 and pp!=66 are not this encoding.
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, [0xC4, 0xE2, 0xED, raw[3], 0xCB])
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, [0xC4, 0xE2, 0x69, raw[3], 0xCB])
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, [0xC4, 0xE2, 0xE8, raw[3], 0xCB])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0xC4, 0x42, 0xA9, 0xB4, 0xCB])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.b, ("x", 11))
                self.assertEqual(row.cc, 10)
                row = dec(mod, [0xC4, 0xE2, 0xE9, 0xB4, 0x08])
                self.assertEqual(row.b[0], "m")

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # luq: 10 + low52(3*4); high source bits ignored,
                # low52((2**52-1)**2) == 1.
                m = run(mod, CASES["vpmadd52luq"],
                        {1: qwords(10, 100),
                         2: qwords(3, MASK52 | (0xFFF << 52)),
                         3: qwords(4, MASK52 | (0xABC << 52))})
                self.assertEqual(m.xmm[1], qwords(22, 101))
                # huq: high52(3*4) == 0; high52(2**51 * 4) == 2.
                m = run(mod, CASES["vpmadd52huq"],
                        {1: qwords(10, 100),
                         2: qwords(3, 1 << 51),
                         3: qwords(4, 4)})
                self.assertEqual(m.xmm[1], qwords(10, 102))
                # Accumulator wraps modulo 2**64 per lane.
                m = run(mod, CASES["vpmadd52luq"],
                        {1: qwords((1 << 64) - 5, 0),
                         2: qwords(3, 0), 3: qwords(4, 0)})
                self.assertEqual(m.xmm[1], qwords(7, 0))
                # Memory r/m form.
                m = run(mod, [0xC4, 0xE2, 0xE9, 0xB5, 0x08],
                        {1: qwords(10, 100), 2: qwords(1 << 51, 3)},
                        {0: 0x1000},
                        {0x1000: qwords(4, 4)})
                self.assertEqual(m.xmm[1], qwords(12, 100))
                # Extended registers execute.
                m = run(mod, [0xC4, 0x42, 0xA9, 0xB4, 0xCB],
                        {9: qwords(1, 2), 10: qwords(3, 5),
                         11: qwords(4, 6)})
                self.assertEqual(m.xmm[9], qwords(13, 32))

if __name__ == "__main__":
    unittest.main()
