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


# vptestnmb k3, xmm2, xmm3 / k3{k4}; vptestnmw same shape
CASES = {"vptestnmb": [0x62, 0xF2, 0x6E, 0x08, 0x26, 0xDB],
         "vptestnmbm": [0x62, 0xF2, 0x6E, 0x0C, 0x26, 0xDB],
         "vptestnmw": [0x62, 0xF2, 0xEE, 0x08, 0x26, 0xDB],
         "vptestnmwm": [0x62, 0xF2, 0xEE, 0x0C, 0x26, 0xDB]}


def packb(lanes):
    return sum((v & 0xFF) << (8 * i)
               for i, v in enumerate(lanes))


S1 = packb([0xFF, 0x0F, 0xF0, 0x00, 0x55, 0xAA, 0x01, 0x80,
            0xFF, 0x0F, 0xF0, 0x00, 0x55, 0xAA, 0x01, 0x80])
S2 = packb([0x0F, 0xF0, 0x0F, 0xFF, 0x55, 0x55, 0x02, 0x80,
            0x00, 0xFF, 0xFF, 0xFF, 0xAA, 0xAA, 0x01, 0x7F])
OLDK = 0xAAAAAAAAAAAAAAAA


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name[:-1]
                                     if name.endswith("m") else name)
                    self.assertEqual(row.size, len(raw))
                    aaa = 4 << 8 if name.endswith("m") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("k", 3), ("x", 3), 2 | aaa))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6E, 0x08, 0x26, 0x48, 0x01])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vptestnmb", ("k", 1), "m", 16, 2, 7))
                row = dec(mod, [0x62, 0xF2, 0xEE, 0x09, 0x26, 0x78, 0x01])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4], row.cc),
                                 ("vptestnmw", ("k", 7), "m", 16,
                                  2 | (1 << 8)))
                row = dec(mod, [0x62, 0xF2, 0x6E, 0x08, 0x26, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4]),
                                 ("vptestnmb", "m", -16))
                row = dec(mod, [0x62, 0xF2, 0x6E, 0x08, 0x26, 0xC3])
                self.assertEqual((row.op, row.a), ("vptestnmb", ("k", 0)))
                # zeroing z (masked and aaa=0), 256-bit,
                # 512-bit, broadcast b, V' cleared
                # (source1 xmm18), wrong pp (none, 66 is
                # vptestmb, F2), U=0, wrong mm (0F, 0F3A,
                # none), wrong opcode, R cleared and R'
                # cleared (dest above k7), X cleared
                # (source2 xmm19).
                for raw in ([0x62, 0xF2, 0x6E, 0x8C, 0x26, 0xDB],
                            [0x62, 0xF2, 0x6E, 0x88, 0x26, 0xDB],
                            [0x62, 0xF2, 0x6E, 0x28, 0x26, 0xDB],
                            [0x62, 0xF2, 0x6E, 0x48, 0x26, 0xDB],
                            [0x62, 0xF2, 0x6E, 0x18, 0x26, 0xDB],
                            [0x62, 0xF2, 0x6E, 0x00, 0x26, 0xDB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x26, 0xDB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x26, 0xDB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x26, 0xDB],
                            [0x62, 0xF2, 0x6A, 0x08, 0x26, 0xDB],
                            [0x62, 0xF1, 0x6E, 0x08, 0x26, 0xDB],
                            [0x62, 0xF3, 0x6E, 0x08, 0x26, 0xDB],
                            [0x62, 0xF0, 0x6E, 0x08, 0x26, 0xDB],
                            [0x62, 0xF2, 0x6E, 0x08, 0xFF, 0xDB],
                            [0x62, 0x72, 0x6E, 0x08, 0x26, 0xDB],
                            [0x62, 0xE2, 0x6E, 0x08, 0x26, 0xDB],
                            [0x62, 0xB2, 0x6E, 0x08, 0x26, 0xDB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors (source1/source2
            # bytes above; vptestnmb result 0x996E,
            # vptestnmw result 0x00fd).
            with self.subTest(mod=mod.__name__, op="mb"):
                m = run(mod, CASES["vptestnmb"], {2: S1, 3: S2},
                        k={3: (1 << 64) - 1})
                self.assertEqual(m.k[3], 0x996E)
            with self.subTest(mod=mod.__name__, op="mw"):
                m = run(mod, CASES["vptestnmw"], {2: S1, 3: S2},
                        k={3: (1 << 64) - 1})
                self.assertEqual(m.k[3], 0x0002)
            with self.subTest(mod=mod.__name__, op="mb-masked"):
                m = run(mod, CASES["vptestnmbm"], {2: S1, 3: S2},
                        k={3: OLDK, 4: 0x5A3C})
                self.assertEqual(m.k[3], 0x182C)
            with self.subTest(mod=mod.__name__, op="mw-masked"):
                m = run(mod, CASES["vptestnmwm"], {2: S1, 3: S2},
                        k={3: OLDK, 4: 0x5A3C})
                self.assertEqual(m.k[3], 0x0000)
            with self.subTest(mod=mod.__name__, op="mb-mask-full"):
                m = run(mod, CASES["vptestnmbm"], {2: S1, 3: S2},
                        k={3: OLDK, 4: 0xFFFF})
                self.assertEqual(m.k[3], 0x996E)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vptestnmbm"], {2: S1, 3: S2},
                        k={3: 0x1234, 4: 0})
                self.assertEqual(m.k[3], 0)
                m = run(mod, CASES["vptestnmwm"], {2: S1, 3: S2},
                        k={3: 0x1234, 4: 0})
                self.assertEqual(m.k[3], 0)
            with self.subTest(mod=mod.__name__, op="mem-mb-k1"):
                m = run(mod, [0x62, 0xF2, 0x6E, 0x08, 0x26, 0x48, 0x01],
                        {2: S1}, {0: 0x1000}, {0x1010: S2},
                        k={1: (1 << 64) - 1})
                self.assertEqual(m.k[1], 0x996E)
            with self.subTest(mod=mod.__name__, op="mem-mw-k7k1"):
                m = run(mod, [0x62, 0xF2, 0xEE, 0x09, 0x26, 0x78, 0x01],
                        {2: S1}, {0: 0x1000}, {0x1010: S2},
                        k={7: OLDK, 1: 0x5A})
                self.assertEqual(m.k[7], 0x0002)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF2, 0x6E, 0x08, 0x26, 0x48, 0xFF],
                        {2: S1}, {0: 0x1000}, {0x0FF0: S2}, k={1: 0})
                self.assertEqual(m.k[1], 0x996E)
            with self.subTest(mod=mod.__name__, op="alias-writemask"):
                # vptestnmb k3{k3}, xmm2, xmm3
                m = run(mod, [0x62, 0xF2, 0x6E, 0x0B, 0x26, 0xDB],
                        {2: S1, 3: S2}, k={3: 0x5A3C})
                self.assertEqual(m.k[3], 0x182C)
            with self.subTest(mod=mod.__name__, op="dest-k0"):
                m = run(mod, [0x62, 0xF2, 0x6E, 0x08, 0x26, 0xC3],
                        {2: S1, 3: S2}, k={0: OLDK})
                self.assertEqual(m.k[0], 0x996E)


if __name__ == "__main__":
    unittest.main()
