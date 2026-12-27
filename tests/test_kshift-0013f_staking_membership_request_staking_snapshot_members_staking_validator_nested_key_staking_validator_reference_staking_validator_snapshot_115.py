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


# kshiftl/kshiftr b/w/d/q k1, k2, 3 (VEX.L0.66.0F3A 30-33 /r ib)
CASES = {"kshiftlb": [0xC4, 0xE3, 0x79, 0x32, 0xCA, 0x03],
         "kshiftlw": [0xC4, 0xE3, 0xF9, 0x32, 0xCA, 0x03],
         "kshiftld": [0xC4, 0xE3, 0x79, 0x33, 0xCA, 0x03],
         "kshiftlq": [0xC4, 0xE3, 0xF9, 0x33, 0xCA, 0x03],
         "kshiftrb": [0xC4, 0xE3, 0x79, 0x30, 0xCA, 0x03],
         "kshiftrw": [0xC4, 0xE3, 0xF9, 0x30, 0xCA, 0x03],
         "kshiftrd": [0xC4, 0xE3, 0x79, 0x31, 0xCA, 0x03],
         "kshiftrq": [0xC4, 0xE3, 0xF9, 0x31, 0xCA, 0x03]}

S = 0x0123456789ABCDEF
# Native-verified: S shifted by 3, truncated per width
RESULT = {"kshiftlb": 0x78, "kshiftlw": 0x6F78,
          "kshiftld": 0x4D5E6F78, "kshiftlq": 0x091A2B3C4D5E6F78,
          "kshiftrb": 0x1D, "kshiftrw": 0x19BD,
          "kshiftrd": 0x113579BD, "kshiftrq": 0x002468ACF13579BD}
OLDK = 0xAAAAAAAAAAAAAAAA


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("k", 1), ("k", 2), 3))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0xC4, 0xE3, 0x79, 0x32, 0xFE, 0xFF])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("kshiftlb", ("k", 7), ("k", 6), 255))
                row = dec(mod, [0xC4, 0xE3, 0xF9, 0x31, 0xC3, 0x00])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("kshiftrq", ("k", 0), ("k", 3), 0))
                # L=1, pp none/F3/F2, VEX.vvvv
                # other than 1111, m-mmmm 0F/0F38,
                # VEX.R cleared (dest above k7),
                # VEX.X/B cleared (non-canonical,
                # executes natively), memory
                # r/m, other opcode, legacy/REX
                # prefix before VEX, 2-byte VEX
                # and the EVEX form.
                for raw in ([0xC4, 0xE3, 0x7D, 0x32, 0xCA, 0x03],
                            [0xC4, 0xE3, 0x78, 0x32, 0xCA, 0x03],
                            [0xC4, 0xE3, 0x7A, 0x32, 0xCA, 0x03],
                            [0xC4, 0xE3, 0x7B, 0x32, 0xCA, 0x03],
                            [0xC4, 0xE3, 0x71, 0x32, 0xCA, 0x03],
                            [0xC4, 0xE1, 0x79, 0x32, 0xCA, 0x03],
                            [0xC4, 0xE2, 0x79, 0x32, 0xCA, 0x03],
                            [0xC4, 0x63, 0x79, 0x32, 0xCA, 0x03],
                            [0xC4, 0xC3, 0x79, 0x32, 0xCA, 0x03],
                            [0xC4, 0xA3, 0x79, 0x32, 0xCA, 0x03],
                            [0xC4, 0xE3, 0x79, 0x32, 0x0A, 0x03],
                            [0xC4, 0xE3, 0x79, 0x34, 0xCA, 0x03],
                            [0x66, 0xC4, 0xE3, 0x79, 0x32, 0xCA, 0x03],
                            [0x48, 0xC4, 0xE3, 0x79, 0x32, 0xCA, 0x03],
                            [0xC5, 0x79, 0x32, 0xCA, 0x03],
                            [0x62, 0xE3, 0x79, 0x08, 0x32, 0xCA, 0x03]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, raw, {}, k={1: OLDK, 2: S})
                    self.assertEqual(m.k[1], RESULT[name])
            with self.subTest(mod=mod.__name__, op="count-eq-width"):
                m = run(mod, [0xC4, 0xE3, 0x79, 0x32, 0xCA, 0x08],
                        {}, k={1: OLDK, 2: S})
                self.assertEqual(m.k[1], 0)
            with self.subTest(mod=mod.__name__, op="lq63"):
                m = run(mod, [0xC4, 0xE3, 0xF9, 0x33, 0xCA, 0x3F],
                        {}, k={1: OLDK, 2: S})
                self.assertEqual(m.k[1], 0x8000000000000000)
            with self.subTest(mod=mod.__name__, op="lq64-rq255"):
                m = run(mod, [0xC4, 0xE3, 0xF9, 0x33, 0xCA, 0x40],
                        {}, k={1: OLDK, 2: S})
                self.assertEqual(m.k[1], 0)
                m = run(mod, [0xC4, 0xE3, 0xF9, 0x31, 0xCA, 0xFF],
                        {}, k={1: OLDK, 2: S})
                self.assertEqual(m.k[1], 0)
            with self.subTest(mod=mod.__name__, op="k7-k6-255"):
                m = run(mod, [0xC4, 0xE3, 0x79, 0x32, 0xFE, 0xFF],
                        {}, k={7: OLDK, 6: S})
                self.assertEqual(m.k[7], 0)
            with self.subTest(mod=mod.__name__, op="alias-count0"):
                # kshiftlb k1, k1, 0: low byte kept, rest zeroed
                m = run(mod, [0xC4, 0xE3, 0x79, 0x32, 0xC9, 0x00],
                        {}, k={1: S})
                self.assertEqual(m.k[1], 0xEF)
            with self.subTest(mod=mod.__name__, op="zero-src"):
                m = run(mod, CASES["kshiftlq"], {}, k={1: OLDK, 2: 0})
                self.assertEqual(m.k[1], 0)


if __name__ == "__main__":
    unittest.main()
