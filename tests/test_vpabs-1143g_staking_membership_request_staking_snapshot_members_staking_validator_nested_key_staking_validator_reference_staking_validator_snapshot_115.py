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


# vpabsb/w/d/q xmm1{k3}, xmm2 and {z} forms
CASES = {"vpabsb": [0x62, 0xF2, 0x7D, 0x0B, 0x1C, 0xCA],
         "vpabsw": [0x62, 0xF2, 0x7D, 0x0B, 0x1D, 0xCA],
         "vpabsd": [0x62, 0xF2, 0x7D, 0x0B, 0x1E, 0xCA],
         "vpabsq": [0x62, 0xF2, 0xFD, 0x0B, 0x1F, 0xCA],
         "vpabsbz": [0x62, 0xF2, 0x7D, 0x8B, 0x1C, 0xCA],
         "vpabsqz": [0x62, 0xF2, 0xFD, 0x8B, 0x1F, 0xCA]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


SRC_B = pack(8, [0x80, 0xFF, 0, 1, 0xFB, 0x7F, 0x81, 2,
                 0xFE, 10, 0xF6, 100, 0x9C, 3, 0xFD, 0])
ABS_B = pack(8, [128, 1, 0, 1, 5, 127, 127, 2,
                 2, 10, 10, 100, 100, 3, 3, 0])
SRC_W = pack(16, [0x8000, 0xFFFF, 0, 123, 0xFF85, 0x7FFF, 0x8001, 5])
ABS_W = pack(16, [0x8000, 1, 0, 123, 123, 0x7FFF, 0x7FFF, 5])
SRC_D = pack(32, [0x80000000, 0xFFFFFFFF, 0, (-123456) & 0xFFFFFFFF])
ABS_D = pack(32, [0x80000000, 1, 0, 123456])
SRC_Q = pack(64, [1 << 63, (-5) & ((1 << 64) - 1)])
ABS_Q = pack(64, [1 << 63, 5])
OLD = pack(8, [0x55] * 16)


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
                                     (("x", 1), ("x", 2), (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0xFD, 0x8F, 0x1F, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpabsq", "m", 16,
                                  (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x09, 0x1C, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpabsb", "m", -16, 1 << 8))
                # aaa=0 (unmasked, separate form),
                # 256-bit, 512-bit, broadcast,
                # V' cleared, vvvv != 1111, wrong
                # pp, U=0, wrong mm, dest above
                # xmm15 (R' cleared), source above
                # xmm15 (X cleared), wrong W for
                # each opcode (1C/1D/1E need W=0,
                # 1F vpabsq needs W=1).
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x2B, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x4B, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x1B, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x03, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x75, 0x0B, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x0B, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x79, 0x0B, 0x1C, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x0B, 0x1C, 0xCA],
                            [0x62, 0xE2, 0x7D, 0x0B, 0x1C, 0xCA],
                            [0x62, 0xB2, 0x7D, 0x0B, 0x1C, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x0B, 0x1C, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x0B, 0x1D, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x0B, 0x1E, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0B, 0x1F, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512BW/DQ/VL vectors; the
            # most negative lane wraps to itself.
            with self.subTest(mod=mod.__name__, op="vpabsb"):
                m = run(mod, CASES["vpabsb"], {1: OLD, 2: SRC_B},
                        k={3: 0x8001})
                self.assertEqual(m.xmm[1],
                                 pack(8, [0x80] + [0x55] * 14 + [0]))
                m = run(mod, CASES["vpabsb"], {1: OLD, 2: SRC_B},
                        k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], ABS_B)
            with self.subTest(mod=mod.__name__, op="vpabsbz"):
                m = run(mod, CASES["vpabsbz"], {1: OLD, 2: SRC_B},
                        k={3: 0x8001})
                self.assertEqual(m.xmm[1], pack(8, [0x80] + [0] * 15))
            with self.subTest(mod=mod.__name__, op="vpabsw"):
                m = run(mod, CASES["vpabsw"], {1: OLD, 2: SRC_W},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(16, [0x8000, 0x5555, 0]
                                          + [0x5555] * 5))
                m = run(mod, CASES["vpabsw"], {1: OLD, 2: SRC_W},
                        k={3: 0xFF})
                self.assertEqual(m.xmm[1], ABS_W)
            with self.subTest(mod=mod.__name__, op="vpabsd"):
                m = run(mod, CASES["vpabsd"], {1: OLD, 2: SRC_D},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x80000000, 0x55555555, 0,
                                           0x55555555]))
                m = run(mod, CASES["vpabsd"], {1: OLD, 2: SRC_D},
                        k={3: 0xF})
                self.assertEqual(m.xmm[1], ABS_D)
            with self.subTest(mod=mod.__name__, op="vpabsq"):
                m = run(mod, CASES["vpabsq"], {1: OLD, 2: SRC_Q},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack(64, [1 << 63,
                                           0x5555555555555555]))
                m = run(mod, CASES["vpabsq"], {1: OLD, 2: SRC_Q},
                        k={3: 0x3})
                self.assertEqual(m.xmm[1], ABS_Q)
            with self.subTest(mod=mod.__name__, op="vpabsqz"):
                m = run(mod, CASES["vpabsqz"], {1: OLD, 2: SRC_Q},
                        k={3: 0x2})
                self.assertEqual(m.xmm[1], pack(64, [0, 5]))
            with self.subTest(mod=mod.__name__, op="mem-mq-z-k7"):
                m = run(mod, [0x62, 0xF2, 0xFD, 0x8F, 0x1F, 0x48, 0x01],
                        {1: OLD}, {0: 0x1000}, {0x1010: SRC_Q},
                        k={7: 0x2})
                self.assertEqual(m.xmm[1], pack(64, [0, 5]))
            with self.subTest(mod=mod.__name__, op="mem-mb"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x09, 0x1C, 0x48, 0xFF],
                        {1: OLD}, {0: 0x1000}, {0x0FF0: SRC_B},
                        k={1: 0x8001})
                self.assertEqual(m.xmm[1],
                                 pack(8, [0x80] + [0x55] * 14 + [0]))
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x0B, 0x1C, 0xD2],
                        {2: SRC_B}, k={3: 0xFFFF})
                self.assertEqual(m.xmm[2], ABS_B)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpabsb"], {1: OLD, 2: SRC_B},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, CASES["vpabsbz"], {1: OLD, 2: SRC_B},
                        k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
