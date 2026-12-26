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
CASES = {'vpopcntb': [0x62, 0xF2, 0x7D, 0x08, 0x54, 0xCB],
         'vpopcntw': [0x62, 0xF2, 0xFD, 0x08, 0x54, 0xCB],
         'vpopcntd': [0x62, 0xF2, 0x7D, 0x08, 0x55, 0xCB],
         'vpopcntq': [0x62, 0xF2, 0xFD, 0x08, 0x55, 0xCB]}


def pack(lanes, size):
    return sum(v << (8 * size * i) for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.size, len(raw))
                    # L'L=01 (256-bit) is not this form.
                    bad = raw[:]; bad[3] |= 0x20
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)
                    # pp must be 66 (01), not F3 (10).
                    bad = raw[:]; bad[2] = (bad[2] & ~3) | 2
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)
                    # Masking (aaa=k1) is not modelled.
                    bad = raw[:]; bad[3] |= 0x01
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)
                    # R'=0 would name xmm16-31, not modelled.
                    bad = raw[:]; bad[1] &= ~0x10
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)
                    # mm must be 2 (0F38).
                    bad = raw[:]; bad[1] = (bad[1] & ~3) | 3
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)
                    # Reserved vvvv must be 1111.
                    bad = raw[:]; bad[2] &= ~0x08
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0x52, 0x7D, 0x08, 0x55, 0xCB])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpopcntd", ("x", 9), ("x", 11)))
                row = dec(mod, [0x62, 0x52, 0xFD, 0x08, 0x54, 0xCB])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpopcntw", ("x", 9), ("x", 11)))
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0x55, 0x08])
                self.assertEqual(row.b[0], "m")
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0x54, 0x08])
                self.assertEqual((row.op, row.b[0]),
                                 ("vpopcntb", "m"))

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASES["vpopcntb"],
                        {3: pack([0xFF, 0x80, 0x0F, 0x00, 0x55]
                                 + [0xFF] * 11, 1)})
                self.assertEqual(m.xmm[1],
                                 pack([8, 1, 4, 0, 4] + [8] * 11, 1))
                m = run(mod, CASES["vpopcntw"],
                        {3: pack([0xFFFF, 0x8001, 0x00FF, 0x0000,
                                  0xAAAA, 0x1234, 0xF0F0, 0x0001], 2)})
                self.assertEqual(m.xmm[1],
                                 pack([16, 2, 8, 0, 8, 5, 8, 1], 2))
                m = run(mod, CASES["vpopcntd"],
                        {3: pack([0xFFFFFFFF, 0x80000001,
                                  0x0F0F0F0F, 0x00000000], 4)})
                self.assertEqual(m.xmm[1], pack([32, 2, 16, 0], 4))
                m = run(mod, CASES["vpopcntq"],
                        {3: pack([0xFFFFFFFFFFFFFFFF,
                                  0x8000000000000001], 8)})
                self.assertEqual(m.xmm[1], pack([64, 2], 8))
                # Memory source.
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x55, 0x08],
                        {}, {0: 0x1000},
                        {0x1000: pack([0xFFFFFFFF, 0x0F0F0F0F,
                                       0, 0x80000001], 4)})
                self.assertEqual(m.xmm[1], pack([32, 16, 0, 2], 4))
                # Destination aliasing the source (xmm3).
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x55, 0xDB],
                        {3: pack([0xFF, 0xFF00, 0, 0], 4)})
                self.assertEqual(m.xmm[3], pack([8, 8, 0, 0], 4))

if __name__ == "__main__":
    unittest.main()
