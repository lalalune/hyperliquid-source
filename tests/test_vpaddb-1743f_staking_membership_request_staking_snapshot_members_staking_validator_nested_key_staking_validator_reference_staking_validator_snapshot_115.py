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


# vpaddb xmm1{k3}, xmm2, xmm3, plain and {z}
CASES = {"vpaddb": [0x62, 0xF1, 0x6D, 0x0B, 0xFC, 0xCB],
         "vpaddbz": [0x62, 0xF1, 0x6D, 0x8B, 0xFC, 0xCB]}


def packb(lanes):
    return sum((v & 0xFF) << (8 * i)
               for i, v in enumerate(lanes))


OLD = packb([0xA0 + i for i in range(16)])
S1 = packb([0x10 + i for i in range(16)])
S2 = packb([0x80 + i for i in range(16)])
MASK = 0xB4A5
MERGE = packb([0x90, 0xA1, 0x94, 0xA3, 0xA4, 0x9A, 0xA6, 0x9E,
               0xA8, 0xA9, 0xA4, 0xAB, 0xA8, 0xAA, 0xAE, 0xAE])
ZERO = packb([0x90, 0, 0x94, 0, 0, 0x9A, 0, 0x9E,
              0, 0, 0xA4, 0, 0xA8, 0xAA, 0, 0xAE])
MERGE2 = packb([0x90, 0x92, 0x94, 0x96, 0xA4, 0xA5, 0xA6, 0xA7,
                0xA0, 0xA2, 0xA4, 0xA6, 0xAC, 0xAD, 0xAE, 0xAF])
ZERO2 = packb([0x90, 0x92, 0x94, 0x96, 0, 0, 0, 0,
               0xA0, 0xA2, 0xA4, 0xA6, 0, 0, 0, 0])
FULL = packb([0x90 + 2 * i for i in range(16)])
ALIAS1 = packb([0x90, 0x11, 0x94, 0x13, 0x14, 0x9A, 0x16, 0x9E,
                0x18, 0x19, 0xA4, 0x1B, 0xA8, 0xAA, 0x1E, 0xAE])
ALIAS2 = packb([0x90, 0x81, 0x94, 0x83, 0x84, 0x9A, 0x86, 0x9E,
                0x88, 0x89, 0xA4, 0x8B, 0xA8, 0xAA, 0x8E, 0xAE])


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
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xFC, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpaddb", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xFC, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpaddb", "m", -16, 2 | (1 << 8)))
                # aaa=0 (plain/z), W=1,
                # 256/512-bit, L'L=11,
                # broadcast b=1, V' cleared,
                # wrong pp, U=0, wrong mm,
                # wrong opcode (incl. FD
                # vpaddw, FE vpaddd), dest
                # or source2 above xmm15.
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x88, 0xFC, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x6B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFD, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFE, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xFC, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors
            # (old a0..af, source1
            # 10..1f, source2 80..8f,
            # mask 0xb4a5 in k3).
            with self.subTest(mod=mod.__name__, op="merge"):
                m = run(mod, CASES["vpaddb"], {1: OLD, 2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[1], MERGE)
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, CASES["vpaddbz"], {1: OLD, 2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[1], ZERO)
            with self.subTest(mod=mod.__name__, op="merge-mask2"):
                m = run(mod, CASES["vpaddb"], {1: OLD, 2: S1, 3: S2}, k={3: 0x0F0F})
                self.assertEqual(m.xmm[1], MERGE2)
            with self.subTest(mod=mod.__name__, op="zero-mask2"):
                m = run(mod, CASES["vpaddbz"], {1: OLD, 2: S1, 3: S2}, k={3: 0x0F0F})
                self.assertEqual(m.xmm[1], ZERO2)
            with self.subTest(mod=mod.__name__, op="mem-k7z"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xFC, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x1010: S2}, k={7: 0x0F0F})
                self.assertEqual(m.xmm[1], ZERO2)
            with self.subTest(mod=mod.__name__, op="mem-negdisp-mask0"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xFC, 0x48, 0xFF],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x0FF0: S2}, k={1: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="alias-source1"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xFC, 0xD3],
                        {2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[2], ALIAS1)
            with self.subTest(mod=mod.__name__, op="alias-source2"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xFC, 0xDB],
                        {2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[3], ALIAS2)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpaddb"], {1: OLD, 2: S1, 3: S2}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpaddbz"], {1: OLD, 2: S1, 3: S2}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="full"):
                m = run(mod, CASES["vpaddb"], {1: OLD, 2: S1, 3: S2}, k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], FULL)

if __name__ == "__main__":
    unittest.main()
