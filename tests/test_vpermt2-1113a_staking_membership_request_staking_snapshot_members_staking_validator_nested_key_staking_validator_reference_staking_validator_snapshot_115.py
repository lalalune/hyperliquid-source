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


# vpermt2* xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpermt2b": [0x62, 0xF2, 0x6D, 0x0B, 0x7D, 0xCB],
         "vpermt2w": [0x62, 0xF2, 0xED, 0x0B, 0x7D, 0xCB],
         "vpermt2d": [0x62, 0xF2, 0x6D, 0x0B, 0x7E, 0xCB],
         "vpermt2q": [0x62, 0xF2, 0xED, 0x0B, 0x7E, 0xCB],
         "vpermt2ps": [0x62, 0xF2, 0x6D, 0x0B, 0x7F, 0xCB],
         "vpermt2pd": [0x62, 0xF2, 0xED, 0x0B, 0x7F, 0xCB],
         "vpermt2bz": [0x62, 0xF2, 0x6D, 0x8B, 0x7D, 0xCB],
         "vpermt2dz": [0x62, 0xF2, 0x6D, 0x8B, 0x7E, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


IDX_B = pack(8, list(range(31, 15, -1)))
LO_B = pack(8, [0xA0 + i for i in range(16)])
HI_B = pack(8, [0xB0 + i for i in range(16)])
IDX_W = pack(16, list(range(15, 7, -1)))
LO_W = pack(16, [0xA000 + i for i in range(8)])
HI_W = pack(16, [0xB000 + i for i in range(8)])
IDX_D = pack(32, [7, 6, 5, 4])
LO_D = pack(32, [0xA0000000 + i for i in range(4)])
HI_D = pack(32, [0xB0000000 + i for i in range(4)])
IDX_Q = pack(64, [3, 2])
LO_Q = pack(64, [0xA000000000000000 + i for i in range(2)])
HI_Q = pack(64, [0xB000000000000000 + i for i in range(2)])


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
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x7D, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpermt2b", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x7D, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpermt2b", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, broadcast,
                # V' cleared, wrong pp, U=0, wrong mm,
                # wrong opcode, dest above xmm15 (R'
                # cleared), high table above xmm15
                # (X cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x7D, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x7C, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x7D, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x7D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512VBMI/BW/F/VL vectors.
            with self.subTest(mod=mod.__name__, op="vpermt2b"):
                m = run(mod, CASES["vpermt2b"], {1: LO_B, 2: IDX_B, 3: HI_B},
                        k={3: 0x8001})
                self.assertEqual(m.xmm[1], pack(8, [0xBF]
                                                    + [0xA0 + i for i in range(1, 15)]
                                                    + [0xB0]))
            with self.subTest(mod=mod.__name__, op="vpermt2bz"):
                m = run(mod, CASES["vpermt2bz"], {1: LO_B, 2: IDX_B, 3: HI_B},
                        k={3: 0x8001})
                self.assertEqual(m.xmm[1], pack(8, [0xBF] + [0] * 14 + [0xB0]))
            with self.subTest(mod=mod.__name__, op="vpermt2w"):
                m = run(mod, CASES["vpermt2w"], {1: LO_W, 2: IDX_W, 3: HI_W},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(16, [0xB007, 0xA001, 0xB005]
                                                    + [0xA000 + i for i in range(3, 8)]))
            with self.subTest(mod=mod.__name__, op="vpermt2d"):
                m = run(mod, CASES["vpermt2d"], {1: LO_D, 2: IDX_D, 3: HI_D},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [0xB0000003, 0xA0000001,
                                                    0xB0000001, 0xA0000003]))
            with self.subTest(mod=mod.__name__, op="vpermt2dz"):
                m = run(mod, CASES["vpermt2dz"], {1: LO_D, 2: IDX_D, 3: HI_D},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [0xB0000003, 0,
                                                    0xB0000001, 0]))
            with self.subTest(mod=mod.__name__, op="vpermt2ps"):
                m = run(mod, CASES["vpermt2ps"], {1: LO_D, 2: IDX_D, 3: HI_D},
                        k={3: 0xA})
                self.assertEqual(m.xmm[1], pack(32, [0xA0000000, 0xB0000002,
                                                    0xA0000002, 0xB0000000]))
            with self.subTest(mod=mod.__name__, op="vpermt2q"):
                m = run(mod, CASES["vpermt2q"], {1: LO_Q, 2: IDX_Q, 3: HI_Q},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1], pack(64, [0xB000000000000001,
                                                    0xA000000000000001]))
            with self.subTest(mod=mod.__name__, op="vpermt2pd"):
                m = run(mod, CASES["vpermt2pd"], {1: LO_Q, 2: IDX_Q, 3: HI_Q},
                        k={3: 0x2})
                self.assertEqual(m.xmm[1], pack(64, [0xA000000000000000,
                                                    0xB000000000000000]))
            with self.subTest(mod=mod.__name__, op="mem-b-z-k7"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x7D, 0x48, 0x01],
                        {1: LO_B, 2: IDX_B}, {0: 0x1000}, {0x1010: HI_B},
                        k={7: 0x8001})
                self.assertEqual(m.xmm[1], pack(8, [0xBF] + [0] * 14 + [0xB0]))
            with self.subTest(mod=mod.__name__, op="mem-b-negdisp"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x09, 0x7D, 0x48, 0xFF],
                        {1: LO_B, 2: IDX_B}, {0: 0x1000}, {0x0FF0: HI_B},
                        k={1: 0x8001})
                self.assertEqual(m.xmm[1], pack(8, [0xBF]
                                                    + [0xA0 + i for i in range(1, 15)]
                                                    + [0xB0]))
            with self.subTest(mod=mod.__name__, op="alias-high"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x7D, 0xDB],
                        {2: IDX_B, 3: HI_B}, k={3: 0x8001})
                self.assertEqual(m.xmm[3], pack(8, [0xBF]
                                                    + [0xB0 + i for i in range(1, 15)]
                                                    + [0xB0]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpermt2b"], {1: LO_B, 2: IDX_B, 3: HI_B},
                        k={3: 0})
                self.assertEqual(m.xmm[1], LO_B)
            with self.subTest(mod=mod.__name__, op="index-high-bits"):
                m = run(mod, CASES["vpermt2w"],
                        {1: LO_W, 2: pack(16, [0xFFF9] * 8), 3: HI_W},
                        k={3: 0xFF})
                self.assertEqual(m.xmm[1], pack(16, [0xB001] * 8))
                m = run(mod, CASES["vpermt2b"],
                        {1: LO_B, 2: pack(8, [0xE3] * 16), 3: HI_B},
                        k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], pack(8, [0xA3] * 16))


if __name__ == "__main__":
    unittest.main()
