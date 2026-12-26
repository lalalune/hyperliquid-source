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
EXPECTED = {'staking_membership_request115': ['kmovb', 'kmovw', 'kmovd', 'kmovq', 'kandb', 'kandw', 'kandd', 'kandq', 'kandnb', 'kandnw', 'kandnd', 'kandnq', 'korb', 'korw', 'kord', 'korq', 'kxorb', 'kxorw', 'kxord', 'kxorq', 'kxnorb', 'kxnorw', 'kxnord', 'kxnorq', 'kaddb', 'kaddw', 'kaddd', 'kaddq', 'knotb', 'knotw', 'knotd', 'knotq', 'kortestb', 'kortestw', 'kortestd', 'kortestq', 'ktestb', 'ktestw', 'ktestd', 'ktestq'], 'staking_snapshot_members115': ['kmovb', 'kmovw', 'kmovd', 'kmovq', 'kandb', 'kandw', 'kandd', 'kandq', 'kandnb', 'kandnw', 'kandnd', 'kandnq', 'korb', 'korw', 'kord', 'korq', 'kxorb', 'kxorw', 'kxord', 'kxorq', 'kxnorb', 'kxnorw', 'kxnord', 'kxnorq', 'kaddb', 'kaddw', 'kaddd', 'kaddq', 'knotb', 'knotw', 'knotd', 'knotq', 'kortestb', 'kortestw', 'kortestd', 'kortestq', 'ktestb', 'ktestw', 'ktestd', 'ktestq'], 'staking_validator_nested_key115': ['kmovb', 'kmovw', 'kmovd', 'kmovq', 'kandb', 'kandw', 'kandd', 'kandq', 'kandnb', 'kandnw', 'kandnd', 'kandnq', 'korb', 'korw', 'kord', 'korq', 'kxorb', 'kxorw', 'kxord', 'kxorq', 'kxnorb', 'kxnorw', 'kxnord', 'kxnorq', 'kaddb', 'kaddw', 'kaddd', 'kaddq', 'knotb', 'knotw', 'knotd', 'knotq', 'kortestb', 'kortestw', 'kortestd', 'kortestq', 'ktestb', 'ktestw', 'ktestd', 'ktestq'], 'staking_validator_reference115': ['kmovb', 'kmovw', 'kmovd', 'kmovq', 'kandb', 'kandw', 'kandd', 'kandq', 'kandnb', 'kandnw', 'kandnd', 'kandnq', 'korb', 'korw', 'kord', 'korq', 'kxorb', 'kxorw', 'kxord', 'kxorq', 'kxnorb', 'kxnorw', 'kxnord', 'kxnorq', 'kaddb', 'kaddw', 'kaddd', 'kaddq', 'knotb', 'knotw', 'knotd', 'knotq', 'kortestb', 'kortestw', 'kortestd', 'kortestq', 'ktestb', 'ktestw', 'ktestd', 'ktestq'], 'staking_validator_snapshot115': ['kmovb', 'kmovw', 'kmovd', 'kmovq', 'kandb', 'kandw', 'kandd', 'kandq', 'kandnb', 'kandnw', 'kandnd', 'kandnq', 'korb', 'korw', 'kord', 'korq', 'kxorb', 'kxorw', 'kxord', 'kxorq', 'kxnorb', 'kxnorw', 'kxnord', 'kxnorq', 'kaddb', 'kaddw', 'kaddd', 'kaddq', 'knotb', 'knotw', 'knotd', 'knotq', 'kortestb', 'kortestw', 'kortestd', 'kortestq', 'ktestb', 'ktestw', 'ktestd', 'ktestq']}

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


CASES = {'kmovb': [197, 249, 146, 200], 'kandb': [197, 237, 65, 203], 'kandnb': [197, 237, 66, 203], 'korb': [197, 237, 69, 203], 'kxorb': [197, 237, 71, 203], 'kxnorb': [197, 237, 70, 203], 'kaddb': [197, 237, 74, 203], 'knotb': [197, 249, 68, 202], 'kortestb': [197, 249, 152, 202], 'ktestb': [197, 249, 153, 202], 'kmovw': [197, 248, 146, 200], 'kandw': [197, 236, 65, 203], 'kandnw': [197, 236, 66, 203], 'korw': [197, 236, 69, 203], 'kxorw': [197, 236, 71, 203], 'kxnorw': [197, 236, 70, 203], 'kaddw': [197, 236, 74, 203], 'knotw': [197, 248, 68, 202], 'kortestw': [197, 248, 152, 202], 'ktestw': [197, 248, 153, 202], 'kmovd': [197, 251, 146, 200], 'kandd': [196, 225, 237, 65, 203], 'kandnd': [196, 225, 237, 66, 203], 'kord': [196, 225, 237, 69, 203], 'kxord': [196, 225, 237, 71, 203], 'kxnord': [196, 225, 237, 70, 203], 'kaddd': [196, 225, 237, 74, 203], 'knotd': [196, 225, 249, 68, 202], 'kortestd': [196, 225, 249, 152, 202], 'ktestd': [196, 225, 249, 153, 202], 'kmovq': [196, 225, 251, 146, 200], 'kandq': [196, 225, 236, 65, 203], 'kandnq': [196, 225, 236, 66, 203], 'korq': [196, 225, 236, 69, 203], 'kxorq': [196, 225, 236, 71, 203], 'kxnorq': [196, 225, 236, 70, 203], 'kaddq': [196, 225, 236, 74, 203], 'knotq': [196, 225, 248, 68, 202], 'kortestq': [196, 225, 248, 152, 202], 'ktestq': [196, 225, 248, 153, 202]}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op in EXPECTED[mod.__name__]:
                raw = CASES[op]
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASES["kandb"])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 1), ("k", 3), 2))
                self.assertEqual(dec(mod, CASES["knotq"]).a, ("k", 1))
                self.assertEqual(dec(mod, CASES["knotq"]).b, ("k", 2))
                self.assertEqual(dec(mod, CASES["kortestd"]).b, ("k", 2))
                row = dec(mod, CASES["kmovw"])
                self.assertEqual((row.a, row.b), (("k", 1), ("r", 0)))
                self.assertEqual(dec(mod, CASES["kmovq"]).width, 8)
                # Memory kmov both ways, extended GPR forms.
                row = dec(mod, [0xC5, 0xF8, 0x90, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b),
                                 ("kmovw", ("k", 1), ("m", 0, None, 1, 0x10, False)))
                row = dec(mod, [0xC5, 0xF8, 0x91, 0x08])
                self.assertEqual((row.a, row.b),
                                 (("m", 0, None, 1, 0, False), ("k", 1)))
                row = dec(mod, [0xC4, 0xC1, 0x78, 0x92, 0xF8])
                self.assertEqual((row.a, row.b), (("k", 7), ("r", 8)))
                row = dec(mod, [0xC5, 0x78, 0x93, 0xCF])
                self.assertEqual((row.a, row.b), (("r", 9), ("k", 7)))
                row = dec(mod, [0xC5, 0xCD, 0x41, 0xFD])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 7), ("k", 5), 6))
                # L=0 binary, src1>k7, vvvv!=1111 unary, mod=11
                # memory kmov, memory GPR kmov, memory kortest.
                for bad in ([0xC5, 0xE9, 0x41, 0xCB],
                            [0xC5, 0xBD, 0x41, 0xCB],
                            [0xC5, 0xF1, 0x44, 0xCA],
                            [0xC5, 0xF8, 0x90, 0xC8],
                            [0xC5, 0xF8, 0x92, 0x08],
                            [0xC5, 0xF9, 0x98, 0x08],
                            [0xC5, 0xED, 0x41, 0x08]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)

    def test_execute(self):
        for mod in MODS:
            for op in EXPECTED[mod.__name__]:
                with self.subTest(mod=mod.__name__, op=op):
                    with self.assertRaises(mod.Halt):
                        run(mod, CASES[op], {}, {0: 0x1000, 1: 0x40})


if __name__ == "__main__":
    unittest.main()
