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
EXPECTED = {'staking_membership_request115': ['tileloadd', 'tileloaddt1', 'tilestored', 'tilezero', 'tilerelease', 'ldtilecfg', 'sttilecfg', 'tdpbssd', 'tdpbsud', 'tdpbusd', 'tdpbuud'], 'staking_snapshot_members115': ['tileloadd', 'tileloaddt1', 'tilestored', 'tilezero', 'tilerelease', 'ldtilecfg', 'sttilecfg', 'tdpbssd', 'tdpbsud', 'tdpbusd', 'tdpbuud'], 'staking_validator_nested_key115': ['tileloadd', 'tileloaddt1', 'tilestored', 'tilezero', 'tilerelease', 'ldtilecfg', 'sttilecfg', 'tdpbssd', 'tdpbsud', 'tdpbusd', 'tdpbuud'], 'staking_validator_reference115': ['tileloadd', 'tileloaddt1', 'tilestored', 'tilezero', 'tilerelease', 'ldtilecfg', 'sttilecfg', 'tdpbssd', 'tdpbsud', 'tdpbusd', 'tdpbuud'], 'staking_validator_snapshot115': ['tileloadd', 'tileloaddt1', 'tilestored', 'tilezero', 'tilerelease', 'ldtilecfg', 'sttilecfg', 'tdpbssd', 'tdpbsud', 'tdpbusd', 'tdpbuud']}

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


CASES = {
    "tileloadd": [0xC4, 0xE2, 0x7B, 0x4B, 0x0C, 0x08],
    "tileloaddt1": [0xC4, 0xE2, 0x79, 0x4B, 0x14, 0x08],
    "tilestored": [0xC4, 0xE2, 0x7A, 0x4B, 0x1C, 0x08],
    "tilezero": [0xC4, 0xE2, 0x7B, 0x49, 0xE0],
    "tilerelease": [0xC4, 0xE2, 0x78, 0x49, 0xC0],
    "ldtilecfg": [0xC4, 0xE2, 0x78, 0x49, 0x00],
    "sttilecfg": [0xC4, 0xE2, 0x79, 0x49, 0x00],
    "tdpbssd": [0xC4, 0xE2, 0x63, 0x5E, 0xCA],
    "tdpbsud": [0xC4, 0xE2, 0x62, 0x5E, 0xCA],
    "tdpbusd": [0xC4, 0xE2, 0x61, 0x5E, 0xCA],
    "tdpbuud": [0xC4, 0xE2, 0x60, 0x5E, 0xCA],
}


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
                self.assertEqual(dec(mod, CASES["tileloadd"]).a, ("t", 1))
                self.assertEqual(dec(mod, CASES["tileloadd"]).b,
                                 ("m", 0, 1, 1, 0, False))
                self.assertEqual(dec(mod, CASES["tilestored"]).b, ("t", 3))
                self.assertEqual(dec(mod, CASES["tilezero"]).a, ("t", 4))
                # tdp: reg=dest, r/m=src1, inverted vvvv=src2.
                row = dec(mod, CASES["tdpbssd"])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("t", 1), ("t", 2), 3))
                # Extended base/stride and tmm7 forms.
                row = dec(mod, [0xC4, 0x82, 0x7B, 0x4B, 0x3C, 0x08])
                self.assertEqual((row.a, row.b),
                                 (("t", 7), ("m", 8, 9, 1, 0, False)))
                row = dec(mod, [0xC4, 0x82, 0x7A, 0x4B, 0x44, 0x1A, 0x10])
                self.assertEqual((row.a, row.b),
                                 (("m", 10, 11, 1, 0x10, False), ("t", 0)))
                self.assertEqual(
                    dec(mod, [0xC4, 0xC2, 0x78, 0x49, 0x00]).a,
                    ("m", 8, None, 1, 0, False))
                row = dec(mod, [0xC4, 0xE2, 0x53, 0x5E, 0xFE])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("t", 7), ("t", 6), 5))
                # Register tileloadd, scaled stride, memory tdp,
                # L=1, W=1, wrong map and bad vvvv are not AMX.
                for bad in ([0xC4, 0xE2, 0x7B, 0x4B, 0xC8],
                            [0xC4, 0xE2, 0x7B, 0x4B, 0x0C, 0x48],
                            [0xC4, 0xE2, 0x63, 0x5E, 0x0A],
                            [0xC4, 0xE2, 0x7F, 0x4B, 0x0C, 0x08],
                            [0xC4, 0xE2, 0xFB, 0x4B, 0x0C, 0x08],
                            [0xC4, 0xE1, 0x7B, 0x4B, 0x0C, 0x08],
                            [0xC4, 0xE2, 0x73, 0x4B, 0x0C, 0x08],
                            [0xC4, 0xE2, 0x78, 0x49, 0xC8],
                            [0xC4, 0xE2, 0x7B, 0x49, 0xE1]):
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
