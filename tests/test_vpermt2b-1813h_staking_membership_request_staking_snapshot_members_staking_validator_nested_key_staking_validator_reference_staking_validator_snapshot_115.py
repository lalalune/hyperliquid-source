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


# vpermt2b xmm1{k3}, xmm2, xmm3, plain and {z}
CASES = {"vpermt2b": [0x62, 0xF2, 0x6D, 0x0B, 0x7D, 0xCB],
         "vpermt2bz": [0x62, 0xF2, 0x6D, 0x8B, 0x7D, 0xCB]}


def packb(lanes):
    return sum((v & 0xFF) << (8 * i)
               for i, v in enumerate(lanes))


IDX = packb([0, 1, 15, 16, 17, 31, 32, 33,
             63, 64, 95, 128, 255, 0xE0, 0x1F, 0x20])
S1 = packb([0x10 + i for i in range(16)])
S2 = packb([0x80 + i for i in range(16)])
MASK = 0xB4A5
MERGE = packb([0x10, 0x11, 0x1F, 0x13, 0x14, 0x8F, 0x16, 0x11,
               0x18, 0x19, 0x8F, 0x1B, 0x8F, 0x10, 0x1E, 0x10])
ZERO = packb([0x10, 0, 0x1F, 0, 0, 0x8F, 0, 0x11,
              0, 0, 0x8F, 0, 0x8F, 0x10, 0, 0x10])
FULL = packb([0x10, 0x11, 0x1F, 0x80, 0x81, 0x8F, 0x10, 0x11,
              0x8F, 0x10, 0x8F, 0x10, 0x8F, 0x10, 0x8F, 0x10])
M8001 = packb([0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
               0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x10])
Z8001 = packb([0x10] + [0] * 14 + [0x10])
MEMK7Z2 = packb([0, 0x11] + [0] * 14)
ALIAS1 = packb([0x80, 0x11, 0x82, 0x13, 0x14, 0x85, 0x16, 0x87,
                0x18, 0x19, 0x8A, 0x1B, 0x8C, 0x8D, 0x1E, 0x8F])
ALIAS2 = packb([0x80, 0x81, 0x8F, 0x83, 0x84, 0x8F, 0x86, 0x81,
                0x88, 0x89, 0x8F, 0x8B, 0x8F, 0x80, 0x8E, 0x80])
ALIAS3 = packb([0x10, 0x11, 0x1F, 0x13, 0x14, 0x20, 0x16, 0x11,
                0x18, 0x19, 0x20, 0x1B, 0x20, 0x10, 0x1E, 0x10])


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
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x7D, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpermt2b", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x7D, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpermt2b", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked (plain and z),
                # W=1 (vpermt2w), 256-bit,
                # 512-bit, L'L=11, b=1, V'
                # cleared (indices xmm18),
                # wrong pp (none, F3, F2),
                # U=0, wrong mm (0F, 0F3A,
                # none), wrong opcode (incl.
                # 75 vpermi2b, 76), dest above
                # xmm15 (R' cleared), table2
                # above xmm15 (X cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4B, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x6B, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0B, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0B, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x7D, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x7D, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x7D, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x76, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x7D, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x7D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors (index
            # bytes in xmm2, table1 bytes
            # 10..1f in old dest, table2 80..8f,
            # mask 0xb4a5 in k3; index low
            # 5 bits select, high bits
            # ignored).
            with self.subTest(mod=mod.__name__, op="merge"):
                m = run(mod, CASES["vpermt2b"], {1: S1, 2: IDX, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[1], MERGE)
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, CASES["vpermt2bz"], {1: S1, 2: IDX, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[1], ZERO)
            with self.subTest(mod=mod.__name__, op="full"):
                m = run(mod, CASES["vpermt2b"], {1: S1, 2: IDX, 3: S2}, k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], FULL)
            with self.subTest(mod=mod.__name__, op="8001-merge"):
                m = run(mod, CASES["vpermt2b"], {1: S1, 2: IDX, 3: S2}, k={3: 0x8001})
                self.assertEqual(m.xmm[1], M8001)
            with self.subTest(mod=mod.__name__, op="8001-zero"):
                m = run(mod, CASES["vpermt2bz"], {1: S1, 2: IDX, 3: S2}, k={3: 0x8001})
                self.assertEqual(m.xmm[1], Z8001)
            with self.subTest(mod=mod.__name__, op="mem-k7z-mask2"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x7D, 0x48, 0x01],
                        {1: S1, 2: IDX}, {0: 0x1000}, {0x1010: S2}, k={7: 2})
                self.assertEqual(m.xmm[1], MEMK7Z2)
            with self.subTest(mod=mod.__name__, op="mem-negdisp-mask0"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x09, 0x7D, 0x48, 0xFF],
                        {1: S1, 2: IDX}, {0: 0x1000}, {0x0FF0: S2}, k={1: 0})
                self.assertEqual(m.xmm[1], S1)
            with self.subTest(mod=mod.__name__, op="alias-dest-index"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x7D, 0xD3],
                        {2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[2], ALIAS1)
            with self.subTest(mod=mod.__name__, op="alias-dest-table2"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x7D, 0xDB],
                        {2: IDX, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[3], ALIAS2)
            with self.subTest(mod=mod.__name__, op="alias-index-table2"):
                m = run(mod, [0x62, 0xF2, 0x65, 0x0B, 0x7D, 0xCB],
                        {1: S1, 3: IDX}, k={3: MASK})
                self.assertEqual(m.xmm[1], ALIAS3)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpermt2b"], {1: S1, 2: IDX, 3: S2}, k={3: 0})
                self.assertEqual(m.xmm[1], S1)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpermt2bz"], {1: S1, 2: IDX, 3: S2}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)

if __name__ == "__main__":
    unittest.main()
