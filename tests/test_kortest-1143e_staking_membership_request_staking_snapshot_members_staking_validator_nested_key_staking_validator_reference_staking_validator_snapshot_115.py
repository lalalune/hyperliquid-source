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
    machine.k = [0] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = True
    machine.pf = machine.af = True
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


# kortest/ktest b/w/d/q k1, k2
CASES = {"kortestb": [0xC5, 0xF9, 0x98, 0xCA],
         "kortestw": [0xC5, 0xF8, 0x98, 0xCA],
         "kortestd": [0xC4, 0xE1, 0xF9, 0x98, 0xCA],
         "kortestq": [0xC4, 0xE1, 0xF8, 0x98, 0xCA],
         "ktestb": [0xC5, 0xF9, 0x99, 0xCA],
         "ktestw": [0xC5, 0xF8, 0x99, 0xCA],
         "ktestd": [0xC4, 0xE1, 0xF9, 0x99, 0xCA],
         "ktestq": [0xC4, 0xE1, 0xF8, 0x99, 0xCA]}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b),
                                     (("k", 1), ("k", 2)))
            with self.subTest(mod=mod.__name__):
                # Three-byte VEX forms of b/w (W=0) and
                # X/B cleared on q (ignored by CPU).
                row = dec(mod, [0xC4, 0xE1, 0x79, 0x98, 0xCA])
                self.assertEqual((row.op, row.size),
                                 ("kortestb", 5))
                row = dec(mod, [0xC4, 0xE1, 0x78, 0x99, 0xCA])
                self.assertEqual((row.op, row.size),
                                 ("ktestw", 5))
                row = dec(mod, [0xC4, 0x81, 0xF8, 0x98, 0xCA])
                self.assertEqual((row.op, row.size),
                                 ("kortestq", 5))
                row = dec(mod, [0xC5, 0xF9, 0x98, 0xFD])
                self.assertEqual((row.a, row.b),
                                 (("k", 7), ("k", 5)))
                # L set, pp=10/11, vvvv != 1111,
                # R cleared (src1 above k7), memory
                # form (mod != 3), wrong m-mmmm.
                for raw in ([0xC5, 0xFD, 0x98, 0xCA],
                            [0xC5, 0xFA, 0x98, 0xCA],
                            [0xC5, 0xFB, 0x99, 0xCA],
                            [0xC5, 0xF1, 0x98, 0xCA],
                            [0xC5, 0x79, 0x98, 0xCA],
                            [0xC5, 0xF9, 0x98, 0x0A],
                            [0xC4, 0xE2, 0xF8, 0x98, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native AVX512BW/DQ vectors; flags preset
        # all-ones in run() to prove clearing.
        vec = [("kortestb", 0, 0, False, True),
               ("kortestb", 0x100, 0, False, True),
               ("kortestb", 1, 0, False, False),
               ("kortestb", 0, 0x80, False, False),
               ("kortestw", 0x10000, 0, False, True),
               ("kortestw", 0x8000, 0, False, False),
               ("kortestd", 0x100000000, 0, False, True),
               ("kortestd", 0x80000000, 0, False, False),
               ("kortestq", 0, 0, False, True),
               ("kortestq", 1 << 63, 0, False, False),
               ("ktestb", 0xFF, 0, True, True),
               ("ktestb", 0, 1, False, True),
               ("ktestb", 0x0F, 0xF0, False, True),
               ("ktestb", 0xFF, 0xFF, True, False),
               ("ktestb", 0xF0, 0xFF, False, False),
               ("ktestb", 0x100, 0x100, True, True),
               ("ktestw", 0xFFFF, 0, True, True),
               ("ktestw", 0xFF00, 0x00FF, False, True),
               ("ktestd", 0xFFFFFFFF, 0, True, True),
               ("ktestd", 0, 0x80000000, False, True),
               ("ktestq", (1 << 64) - 1, 0, True, True),
               ("ktestq", 0, 1 << 63, False, True),
               ("ktestq", 0x5555, 0xAAAA, False, True)]
        for mod in MODS:
            for name, a, b, cf, zf in vec:
                with self.subTest(mod=mod.__name__, op=name,
                                  a=a, b=b):
                    m = run(mod, CASES[name], {},
                            k={1: a, 2: b})
                    self.assertEqual((m.cf, m.zf), (cf, zf))
                    self.assertEqual(
                        (m.sf, m.of, m.pf, m.af),
                        (False, False, False, False))
                    self.assertEqual((m.k[1], m.k[2]), (a, b))


if __name__ == "__main__":
    unittest.main()
