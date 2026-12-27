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


# vpabsb xmm3{k4}, xmm2 / {z}; vpabsw same shape
CASES = {"vpabsb": [0x62, 0xF2, 0x7D, 0x0C, 0x1C, 0xDA],
         "vpabsbz": [0x62, 0xF2, 0x7D, 0x8C, 0x1C, 0xDA],
         "vpabsw": [0x62, 0xF2, 0x7D, 0x0C, 0x1D, 0xDA],
         "vpabswz": [0x62, 0xF2, 0x7D, 0x8C, 0x1D, 0xDA]}


def packb(lanes):
    return sum((v & 0xFF) << (8 * i)
               for i, v in enumerate(lanes))


SRC = packb([0x80, 0xFF, 0x00, 0x7F, 0x01, 0xFE, 0x40, 0xC0,
             0x80, 0x02, 0xFD, 0x10, 0xF0, 0x5A, 0xA5, 0x99])
OLD = packb([0xA0 + i for i in range(16)])
B_MERGE = packb([0xA0, 0xA1, 0x00, 0x7F, 0x01, 0x02, 0xA6, 0xA7,
                 0xA8, 0x02, 0xAA, 0x10, 0x10, 0xAD, 0x5B, 0xAF])
B_ZERO = packb([0x00, 0x00, 0x00, 0x7F, 0x01, 0x02, 0x00, 0x00,
                0x00, 0x02, 0x00, 0x10, 0x10, 0x00, 0x5B, 0x00])
W_MERGE = packb([0xA0, 0xA1, 0xA2, 0xA3, 0xFF, 0x01, 0xC0, 0x3F,
                 0x80, 0x02, 0xFD, 0x10, 0xAC, 0xAD, 0xAE, 0xAF])
W_ZERO = packb([0x00, 0x00, 0x00, 0x00, 0xFF, 0x01, 0xC0, 0x3F,
                0x80, 0x02, 0xFD, 0x10, 0x00, 0x00, 0x00, 0x00])
B_FULL = packb([0x80, 0x01, 0x00, 0x7F, 0x01, 0x02, 0x40, 0x40,
                0x80, 0x02, 0x03, 0x10, 0x10, 0x5A, 0x5B, 0x67])
W_FULL = packb([0x80, 0x00, 0x00, 0x7F, 0xFF, 0x01, 0xC0, 0x3F,
                0x80, 0x02, 0xFD, 0x10, 0xF0, 0x5A, 0x5B, 0x66])
W_MEM = packb([0x00, 0x00, 0x00, 0x7F, 0x00, 0x00, 0xC0, 0x3F,
               0x80, 0x02, 0x00, 0x00, 0xF0, 0x5A, 0x00, 0x00])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name[:-1]
                                     if name.endswith("z") else name)
                    self.assertEqual(row.size, len(raw))
                    cc = (4 << 8) | ((1 << 16)
                                     if name.endswith("z") else 0)
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 3), ("x", 2), cc))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x0C, 0x1C, 0x48, 0x01])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vpabsb", ("x", 1), "m", 16, 4 << 8, 7))
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x89, 0x1D, 0x78, 0x01])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4], row.cc),
                                 ("vpabsw", ("x", 7), "m", 16,
                                  (1 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x0C, 0x1C, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4]),
                                 ("vpabsb", "m", -16))
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x0C, 0x1C, 0xC2])
                self.assertEqual((row.op, row.a), ("vpabsb", ("x", 0)))
                # inverted R: dest xmm11; inverted B: source xmm10
                row = dec(mod, [0x62, 0x72, 0x7D, 0x0C, 0x1C, 0xDA])
                self.assertEqual(row.a, ("x", 11))
                row = dec(mod, [0x62, 0xD2, 0x7D, 0x0C, 0x1C, 0xDA])
                self.assertEqual(row.b, ("x", 10))
                # aaa=0 unmasked (plain and z), 256-bit,
                # 512-bit, broadcast b, V' cleared,
                # wrong pp (none, F3, F2), W=1,
                # vvvv not 1111, U=0, wrong mm (0F,
                # 0F3A, none), wrong opcode (1E/1F are
                # vpabsd/vpabsq), R' cleared (dest
                # above xmm15), X cleared (source
                # above xmm15).
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x1C, 0xDA],
                            [0x62, 0xF2, 0x7D, 0x88, 0x1C, 0xDA],
                            [0x62, 0xF2, 0x7D, 0x2C, 0x1C, 0xDA],
                            [0x62, 0xF2, 0x7D, 0x4C, 0x1C, 0xDA],
                            [0x62, 0xF2, 0x7D, 0x1C, 0x1C, 0xDA],
                            [0x62, 0xF2, 0x7D, 0x04, 0x1C, 0xDA],
                            [0x62, 0xF2, 0x7C, 0x0C, 0x1C, 0xDA],
                            [0x62, 0xF2, 0x7F, 0x0C, 0x1C, 0xDA],
                            [0x62, 0xF2, 0x7E, 0x0C, 0x1C, 0xDA],
                            [0x62, 0xF2, 0xFD, 0x0C, 0x1C, 0xDA],
                            [0x62, 0xF2, 0x75, 0x0C, 0x1C, 0xDA],
                            [0x62, 0xF2, 0x79, 0x0C, 0x1C, 0xDA],
                            [0x62, 0xF1, 0x7D, 0x0C, 0x1C, 0xDA],
                            [0x62, 0xF3, 0x7D, 0x0C, 0x1C, 0xDA],
                            [0x62, 0xF0, 0x7D, 0x0C, 0x1C, 0xDA],
                            [0x62, 0xF2, 0x7D, 0x0C, 0x1E, 0xDA],
                            [0x62, 0xF2, 0x7D, 0x0C, 0x1F, 0xDA],
                            [0x62, 0xE2, 0x7D, 0x0C, 0x1C, 0xDA],
                            [0x62, 0xB2, 0x7D, 0x0C, 0x1C, 0xDA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors (source/old
            # bytes above, writemask 0x5A3C; word
            # form uses mask low byte 0x3C).
            with self.subTest(mod=mod.__name__, op="b-merge"):
                m = run(mod, CASES["vpabsb"], {2: SRC, 3: OLD},
                        k={4: 0x5A3C})
                self.assertEqual(m.xmm[3], B_MERGE)
            with self.subTest(mod=mod.__name__, op="b-zero"):
                m = run(mod, CASES["vpabsbz"], {2: SRC, 3: OLD},
                        k={4: 0x5A3C})
                self.assertEqual(m.xmm[3], B_ZERO)
            with self.subTest(mod=mod.__name__, op="w-merge"):
                m = run(mod, CASES["vpabsw"], {2: SRC, 3: OLD},
                        k={4: 0x5A3C})
                self.assertEqual(m.xmm[3], W_MERGE)
            with self.subTest(mod=mod.__name__, op="w-zero"):
                m = run(mod, CASES["vpabswz"], {2: SRC, 3: OLD},
                        k={4: 0x5A3C})
                self.assertEqual(m.xmm[3], W_ZERO)
            with self.subTest(mod=mod.__name__, op="full"):
                m = run(mod, CASES["vpabsbz"], {2: SRC, 3: OLD},
                        k={4: 0xFFFF})
                self.assertEqual(m.xmm[3], B_FULL)
                m = run(mod, CASES["vpabsw"], {2: SRC, 3: OLD},
                        k={4: 0xFF})
                self.assertEqual(m.xmm[3], W_FULL)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpabsb"], {2: SRC, 3: OLD},
                        k={4: 0})
                self.assertEqual(m.xmm[3], OLD)
                m = run(mod, CASES["vpabswz"], {2: SRC, 3: OLD},
                        k={4: 0})
                self.assertEqual(m.xmm[3], 0)
            with self.subTest(mod=mod.__name__, op="mem-b"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x0C, 0x1C, 0x48, 0x01],
                        {1: OLD}, {0: 0x1000}, {0x1010: SRC},
                        k={4: 0x5A3C})
                self.assertEqual(m.xmm[1], B_MERGE)
            with self.subTest(mod=mod.__name__, op="mem-w-k1z"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x89, 0x1D, 0x78, 0x01],
                        {7: OLD}, {0: 0x1000}, {0x1010: SRC},
                        k={1: 0x5A})
                self.assertEqual(m.xmm[7], W_MEM)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x0C, 0x1C, 0x48, 0xFF],
                        {1: OLD}, {0: 0x1000}, {0x0FF0: SRC},
                        k={4: 0x5A3C})
                self.assertEqual(m.xmm[1], B_MERGE)
            with self.subTest(mod=mod.__name__, op="alias-source"):
                # vpabsb xmm3{k4}, xmm3 (old = source)
                m = run(mod, [0x62, 0xF2, 0x7D, 0x0C, 0x1C, 0xDB],
                        {3: SRC}, k={4: 0xFFFF})
                self.assertEqual(m.xmm[3], B_FULL)
            with self.subTest(mod=mod.__name__, op="dest-xmm0"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x0C, 0x1C, 0xC2],
                        {0: OLD, 2: SRC}, k={4: 0x5A3C})
                self.assertEqual(m.xmm[0], B_MERGE)


if __name__ == "__main__":
    unittest.main()
