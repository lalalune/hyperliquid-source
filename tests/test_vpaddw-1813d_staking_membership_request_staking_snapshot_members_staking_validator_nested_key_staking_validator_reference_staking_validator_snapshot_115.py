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


# vpaddw xmm1{k3}, xmm2, xmm3, plain and {z}
CASES = {"vpaddw": [0x62, 0xF1, 0x6D, 0x0B, 0xFD, 0xCB],
         "vpaddwz": [0x62, 0xF1, 0x6D, 0x8B, 0xFD, 0xCB]}


def packw(lanes):
    return sum((v & 0xFFFF) << (16 * i)
               for i, v in enumerate(lanes))


OLD = packw([0xA000 + i for i in range(8)])
S1 = packw([0x1000, 0xFFFF, 0x8000, 0x0001,
            0x1234, 0xFF00, 0x00FF, 0x7FFF])
S2 = packw([0x8000, 0x0002, 0x8000, 0xFFFF,
            0x1111, 0x0200, 0xFF01, 0x0001])
MASK = 0xA5
MERGE = packw([0x9000, 0xA001, 0x0000, 0xA003,
               0xA004, 0x0100, 0xA006, 0x8000])
ZERO = packw([0x9000, 0, 0x0000, 0, 0, 0x0100, 0, 0x8000])
MERGE2 = packw([0x9000, 0x0001, 0x0000, 0x0000,
                0xA004, 0xA005, 0xA006, 0xA007])
ZERO2 = packw([0x9000, 0x0001, 0x0000, 0x0000, 0, 0, 0, 0])
FULL = packw([0x9000, 0x0001, 0x0000, 0x0000,
              0x2345, 0x0100, 0x0000, 0x8000])
ALIAS1 = packw([0x9000, 0xFFFF, 0x0000, 0x0001,
                0x1234, 0x0100, 0x00FF, 0x8000])
ALIAS2 = packw([0x9000, 0x0002, 0x0000, 0xFFFF,
                0x1111, 0x0100, 0xFF01, 0x8000])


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
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xFD, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpaddw", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xFD, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpaddw", "m", -16, 2 | (1 << 8)))
                # aaa=0 (plain/z), W=1,
                # 256/512-bit, L'L=11,
                # broadcast b=1, V' cleared,
                # wrong pp, U=0, wrong mm,
                # wrong opcode (incl. FC
                # vpaddb, FE vpaddd), dest
                # or source2 above xmm15.
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xFD, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x88, 0xFD, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xFD, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xFD, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xFD, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x6B, 0xFD, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xFD, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xFD, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0B, 0xFD, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xFD, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0B, 0xFD, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xFD, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xFD, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xFD, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xFD, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFE, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xFD, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xFD, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors
            # (old words a000..a007,
            # source1/source2 as above,
            # mask 0xa5 in k3).
            with self.subTest(mod=mod.__name__, op="merge"):
                m = run(mod, CASES["vpaddw"], {1: OLD, 2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[1], MERGE)
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, CASES["vpaddwz"], {1: OLD, 2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[1], ZERO)
            with self.subTest(mod=mod.__name__, op="merge-mask2"):
                m = run(mod, CASES["vpaddw"], {1: OLD, 2: S1, 3: S2}, k={3: 0x0F})
                self.assertEqual(m.xmm[1], MERGE2)
            with self.subTest(mod=mod.__name__, op="zero-mask2"):
                m = run(mod, CASES["vpaddwz"], {1: OLD, 2: S1, 3: S2}, k={3: 0x0F})
                self.assertEqual(m.xmm[1], ZERO2)
            with self.subTest(mod=mod.__name__, op="mem-k7z"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xFD, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x1010: S2}, k={7: 0x0F})
                self.assertEqual(m.xmm[1], ZERO2)
            with self.subTest(mod=mod.__name__, op="mem-negdisp-mask0"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xFD, 0x48, 0xFF],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x0FF0: S2}, k={1: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="alias-source1"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xFD, 0xD3],
                        {2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[2], ALIAS1)
            with self.subTest(mod=mod.__name__, op="alias-source2"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xFD, 0xDB],
                        {2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[3], ALIAS2)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpaddw"], {1: OLD, 2: S1, 3: S2}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpaddwz"], {1: OLD, 2: S1, 3: S2}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="full"):
                m = run(mod, CASES["vpaddw"], {1: OLD, 2: S1, 3: S2}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], FULL)

if __name__ == "__main__":
    unittest.main()
