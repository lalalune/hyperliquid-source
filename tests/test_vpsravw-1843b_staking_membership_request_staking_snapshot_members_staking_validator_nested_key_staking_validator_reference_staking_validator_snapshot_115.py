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


# vpsravw xmm1{k3}, xmm2, xmm3, plain and {z}
CASES = {"vpsravw": [0x62, 0xF2, 0xED, 0x0B, 0x11, 0xCB],
         "vpsravwz": [0x62, 0xF2, 0xED, 0x8B, 0x11, 0xCB]}


def packw(lanes):
    return sum((v & 0xFFFF) << (16 * i)
               for i, v in enumerate(lanes))


OLD = packw([0xA000, 0xA111, 0xA222, 0xA333,
             0xA444, 0xA555, 0xA666, 0xA777])
S1 = packw([0x8000, 0x7FFF, 0xFF00, 0x00FF,
            0x1234, 0x8001, 0xFFFF, 0x4000])
S2 = packw([0, 1, 4, 15, 16, 17, 255, 256])
S2B = packw([0x8000, 0xFFFF, 8, 2,
             0x0010, 0x0101, 3, 0xFF0F])
MASK = 0xA5
MERGE = packw([0x8000, 0xA111, 0xFFF0, 0xA333,
               0xA444, 0xFFFF, 0xA666, 0x0000])
ZERO = packw([0x8000, 0x0000, 0xFFF0, 0x0000,
              0x0000, 0xFFFF, 0x0000, 0x0000])
MERGE2 = packw([0xA000, 0xA111, 0xFFF0, 0x0000,
                0x0000, 0xFFFF, 0xA666, 0xA777])
ZERO2 = packw([0x0000, 0x0000, 0xFFF0, 0x0000,
               0x0000, 0xFFFF, 0x0000, 0x0000])
FULL = packw([0x8000, 0x3FFF, 0xFFF0, 0x0000,
              0x0000, 0xFFFF, 0xFFFF, 0x0000])
FULLB = packw([0xFFFF, 0x0000, 0xFFFF, 0x003F,
               0x0000, 0xFFFF, 0xFFFF, 0x0000])
ALIAS1 = packw([0x8000, 0x7FFF, 0xFFF0, 0x00FF,
                0x1234, 0xFFFF, 0xFFFF, 0x0000])
ALIAS2 = packw([0x8000, 0x0001, 0xFFF0, 0x000F,
                0x0010, 0xFFFF, 0x00FF, 0x0000])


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
                row = dec(mod, [0x62, 0xF2, 0xED, 0x8F, 0x11, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpsravw", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x09, 0x11, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsravw", "m", -16, 2 | (1 << 8)))
                # aaa=0 (plain/z), W=0,
                # 256/512-bit, L'L=11,
                # broadcast b=1, V' cleared,
                # wrong pp, U=0, wrong mm,
                # wrong opcode (incl. 10
                # vpsrlvw, 12 vpsllvw), dest
                # or source2 above xmm15.
                for raw in ([0x62, 0xF2, 0xED, 0x08, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x11, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x2B, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x4B, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x6B, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1B, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x03, 0x11, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0B, 0x11, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0B, 0x11, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0B, 0x11, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x0B, 0x11, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0x11, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0B, 0x11, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0B, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x10, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x12, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0B, 0x11, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0B, 0x11, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors
            # (old a000..a777, source1
            # 8000 7fff ff00 00ff 1234
            # 8001 ffff 4000, counts
            # 0 1 4 15 16 17 255 256,
            # mask 0xa5 in k3).
            with self.subTest(mod=mod.__name__, op="merge"):
                m = run(mod, CASES["vpsravw"], {1: OLD, 2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[1], MERGE)
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, CASES["vpsravwz"], {1: OLD, 2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[1], ZERO)
            with self.subTest(mod=mod.__name__, op="merge-mask2"):
                m = run(mod, CASES["vpsravw"], {1: OLD, 2: S1, 3: S2}, k={3: 0x3C})
                self.assertEqual(m.xmm[1], MERGE2)
            with self.subTest(mod=mod.__name__, op="zero-mask2"):
                m = run(mod, CASES["vpsravwz"], {1: OLD, 2: S1, 3: S2}, k={3: 0x3C})
                self.assertEqual(m.xmm[1], ZERO2)
            with self.subTest(mod=mod.__name__, op="counts-full"):
                m = run(mod, CASES["vpsravw"], {1: OLD, 2: S1, 3: S2B}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], FULLB)
            with self.subTest(mod=mod.__name__, op="mem-k7z"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x8F, 0x11, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x1010: S2}, k={7: 0x3C})
                self.assertEqual(m.xmm[1], ZERO2)
            with self.subTest(mod=mod.__name__, op="mem-negdisp-mask0"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x09, 0x11, 0x48, 0xFF],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x0FF0: S2}, k={1: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="alias-source1"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x0B, 0x11, 0xD3],
                        {2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[2], ALIAS1)
            with self.subTest(mod=mod.__name__, op="alias-source2"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x0B, 0x11, 0xDB],
                        {2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[3], ALIAS2)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpsravw"], {1: OLD, 2: S1, 3: S2}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpsravwz"], {1: OLD, 2: S1, 3: S2}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="full"):
                m = run(mod, CASES["vpsravw"], {1: OLD, 2: S1, 3: S2}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], FULL)

if __name__ == "__main__":
    unittest.main()
