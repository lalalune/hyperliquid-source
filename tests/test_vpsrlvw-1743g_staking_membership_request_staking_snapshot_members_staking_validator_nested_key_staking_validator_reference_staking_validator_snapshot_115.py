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


# vpsrlvw xmm1{k3}, xmm2, xmm3, plain and {z}
CASES = {"vpsrlvw": [0x62, 0xF2, 0xED, 0x0B, 0x10, 0xCB],
         "vpsrlvwz": [0x62, 0xF2, 0xED, 0x8B, 0x10, 0xCB]}


def packw(lanes):
    return sum((v & 0xFFFF) << (16 * i)
               for i, v in enumerate(lanes))


OLD = packw([0xA0A0 + i for i in range(8)])
S1 = packw([0x9234, 0x5235, 0x3236, 0x1237,
            0x9238, 0x5239, 0x323A, 0x123B])
S2 = packw([0, 1, 15, 16, 17, 255, 8, 3])
MASK = 0xB4A5
FULL = packw([0x9234, 0x291A, 0, 0, 0, 0, 0x0032, 0x0247])
MERGE = packw([0x9234, 0xA0A1, 0, 0xA0A3,
               0xA0A4, 0, 0xA0A6, 0x0247])
ZERO = packw([0x9234, 0, 0, 0, 0, 0, 0, 0x0247])
MERGE2 = packw([0xA0A0, 0xA0A1, 0xA0A2, 0xA0A3,
                0, 0, 0x0032, 0x0247])
ZERO2 = packw([0, 0, 0, 0, 0, 0, 0x0032, 0x0247])
ALIAS1 = packw([0x9234, 0x5235, 0, 0x1237,
                0x9238, 0, 0x323A, 0x0247])
ALIAS2 = packw([0x9234, 1, 0, 16, 17, 0, 8, 0x0247])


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
                row = dec(mod, [0x62, 0xF2, 0xED, 0x8F, 0x10, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpsrlvw", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x09, 0x10, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsrlvw", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked (plain and z),
                # W=0 (#UD natively), 256-bit,
                # 512-bit, L'L=11, broadcast
                # b=1 (#UD natively), V'
                # cleared (source1 xmm18),
                # wrong pp (none, F3, F2), U=0,
                # wrong mm (0F, 0F3A, none),
                # wrong opcode (incl. 11
                # vpsravw, 12 vpsllvw), dest
                # above xmm15 (R' cleared),
                # counts above xmm15 (X
                # cleared).
                for raw in ([0x62, 0xF2, 0xED, 0x08, 0x10, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x10, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x10, 0xCB],
                            [0x62, 0xF2, 0xED, 0x2B, 0x10, 0xCB],
                            [0x62, 0xF2, 0xED, 0x4B, 0x10, 0xCB],
                            [0x62, 0xF2, 0xED, 0x6B, 0x10, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1B, 0x10, 0xCB],
                            [0x62, 0xF2, 0xED, 0x03, 0x10, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0B, 0x10, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0B, 0x10, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0B, 0x10, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x0B, 0x10, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0x10, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0B, 0x10, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0B, 0x10, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x12, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0B, 0x10, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0B, 0x10, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors (mask
            # 0xb4a5 in k3 uses word mask
            # bits 0-7 = 0xa5; old words
            # a0a0..a0a7, source1 words
            # 9234 5235 3236 1237 9238 5239
            # 323a 123b, count words
            # 0 1 15 16 17 255 8 3; counts
            # above 15 give zero).
            with self.subTest(mod=mod.__name__, op="merge"):
                m = run(mod, CASES["vpsrlvw"], {1: OLD, 2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[1], MERGE)
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, CASES["vpsrlvwz"], {1: OLD, 2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[1], ZERO)
            with self.subTest(mod=mod.__name__, op="merge-maskf0"):
                m = run(mod, CASES["vpsrlvw"], {1: OLD, 2: S1, 3: S2}, k={3: 0xF0})
                self.assertEqual(m.xmm[1], MERGE2)
            with self.subTest(mod=mod.__name__, op="zero-maskf0"):
                m = run(mod, CASES["vpsrlvwz"], {1: OLD, 2: S1, 3: S2}, k={3: 0xF0})
                self.assertEqual(m.xmm[1], ZERO2)
            with self.subTest(mod=mod.__name__, op="mem-k7z-maskf0"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x8F, 0x10, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x1010: S2}, k={7: 0xF0})
                self.assertEqual(m.xmm[1], ZERO2)
            with self.subTest(mod=mod.__name__, op="mem-negdisp-full"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x09, 0x10, 0x48, 0xFF],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x0FF0: S2}, k={1: 0xFF})
                self.assertEqual(m.xmm[1], FULL)
            with self.subTest(mod=mod.__name__, op="alias-source1"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x0B, 0x10, 0xD3],
                        {2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[2], ALIAS1)
            with self.subTest(mod=mod.__name__, op="alias-counts"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x0B, 0x10, 0xDB],
                        {2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[3], ALIAS2)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpsrlvw"], {1: OLD, 2: S1, 3: S2}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpsrlvwz"], {1: OLD, 2: S1, 3: S2}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="full"):
                m = run(mod, CASES["vpsrlvw"], {1: OLD, 2: S1, 3: S2}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], FULL)

if __name__ == "__main__":
    unittest.main()
