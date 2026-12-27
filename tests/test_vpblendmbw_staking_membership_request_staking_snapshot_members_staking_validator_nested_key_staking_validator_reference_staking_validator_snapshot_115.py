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


# vpblendmb/vpblendmw xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpblendmb": [0x62, 0xF2, 0x6D, 0x0B, 0x66, 0xCB],
         "vpblendmw": [0x62, 0xF2, 0xED, 0x0B, 0x66, 0xCB],
         "vpblendmbz": [0x62, 0xF2, 0x6D, 0x8B, 0x66, 0xCB],
         "vpblendmwz": [0x62, 0xF2, 0xED, 0x8B, 0x66, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


SRC1 = pack(8, list(range(16)))
SRC2 = pack(8, [0xA0 + i for i in range(16)])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name.rstrip("z"))
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3), 2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0xED, 0x8F, 0x66, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpblendmw", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x66, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpblendmb", "m", -16, 2 | (1 << 8)))
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0B, 0x66, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x66, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x66, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x66, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpblendmb"):
                m = run(mod, CASES["vpblendmb"], {2: SRC1, 3: SRC2},
                        k={3: 0x8001})
                self.assertEqual(m.xmm[1], pack(8, [0xA0] + list(range(1, 15))
                                                + [0xAF]))
            with self.subTest(mod=mod.__name__, op="vpblendmbz"):
                m = run(mod, CASES["vpblendmbz"], {2: SRC1, 3: SRC2},
                        k={3: 0x8001})
                self.assertEqual(m.xmm[1], pack(8, [0xA0] + [0] * 14 + [0xAF]))
            with self.subTest(mod=mod.__name__, op="vpblendmw"):
                m = run(mod, CASES["vpblendmw"], {2: SRC1, 3: SRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(8, [0xA0, 0xA1, 2, 3, 0xA4, 0xA5]
                                      + list(range(6, 16))))
            with self.subTest(mod=mod.__name__, op="vpblendmwz"):
                m = run(mod, CASES["vpblendmwz"], {2: SRC1, 3: SRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(8, [0xA0, 0xA1, 0, 0, 0xA4, 0xA5]
                                      + [0] * 10))
            with self.subTest(mod=mod.__name__, op="mem-mw-z-k7"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x8F, 0x66, 0x48, 0x01],
                        {2: SRC1}, {0: 0x1000}, {0x1010: SRC2}, k={7: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(8, [0xA0, 0xA1, 0, 0, 0xA4, 0xA5]
                                      + [0] * 10))
            with self.subTest(mod=mod.__name__, op="mem-mb"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x09, 0x66, 0x48, 0xFF],
                        {2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2}, k={1: 0x8001})
                self.assertEqual(m.xmm[1], pack(8, [0xA0] + list(range(1, 15))
                                                + [0xAF]))
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x66, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x8001})
                self.assertEqual(m.xmm[2], pack(8, [0xA0] + list(range(1, 15))
                                                + [0xAF]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpblendmb"], {2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], SRC1)


if __name__ == "__main__":
    unittest.main()
