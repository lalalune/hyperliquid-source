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


# vpermw xmm1{k3}, xmm2, xmm3 and {z} form
# (index source1 = xmm2, data source2 = xmm3)
CASES = {"vpermw": [0x62, 0xF2, 0xED, 0x0B, 0x8D, 0xCB],
         "vpermwz": [0x62, 0xF2, 0xED, 0x8B, 0x8D, 0xCB]}


def pack(lanes):
    return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(lanes))


OLD = pack([0xA000 + i for i in range(8)])
IDX = pack([7, 0xFFF6, 5, 0x8004, 3, 2, 1, 0])
DATA = pack([0x100 + i for i in range(8)])
FULL = pack([0x107, 0x106, 0x105, 0x104,
             0x103, 0x102, 0x101, 0x100])
MERGE = pack([0xA000, 0x106, 0xA002, 0x104,
              0x103, 0xA005, 0x101, 0xA007])
ZERO = pack([0, 0x106, 0, 0x104, 0x103, 0, 0x101, 0])
CC = 2 | (3 << 8)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, "vpermw")
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3), CC | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0xED, 0x8F, 0x8D, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpermw", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x09, 0x8D, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpermw", "m", -16, 2 | (1 << 8)))
                # W=0 (vpermb, separate op), aaa=0
                # unmasked, 256-bit, 512-bit,
                # broadcast b=1, V' cleared, wrong
                # pp (F3/F2/none), U=0, wrong mm
                # (0F/0F3A/none), wrong opcode,
                # dest above xmm15 (R' cleared),
                # data above xmm15 (X cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x8D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x2B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x4B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x03, 0x8D, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x8E, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0B, 0x8D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors: index
            # words 7,fff6,5,8004,3,2,1,0, data
            # words 0100..0107, old dest
            # a000..a007.
            with self.subTest(mod=mod.__name__, op="merge"):
                m = run(mod, CASES["vpermw"],
                        {1: OLD, 2: IDX, 3: DATA}, k={3: 0x5A})
                self.assertEqual(m.xmm[1], MERGE)
            with self.subTest(mod=mod.__name__, op="zeroing"):
                m = run(mod, CASES["vpermwz"],
                        {1: OLD, 2: IDX, 3: DATA}, k={3: 0x5A})
                self.assertEqual(m.xmm[1], ZERO)
            with self.subTest(mod=mod.__name__, op="full"):
                m = run(mod, CASES["vpermw"],
                        {1: OLD, 2: IDX, 3: DATA}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], FULL)
            with self.subTest(mod=mod.__name__, op="idx-bits"):
                # Index words 8..15 select data
                # words 0..7 (only low 3 bits).
                idx2 = pack([8 + i for i in range(8)])
                m = run(mod, CASES["vpermwz"],
                        {1: OLD, 2: idx2, 3: DATA}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], DATA)
            with self.subTest(mod=mod.__name__, op="mem-z-k7"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x8F, 0x8D, 0x48, 0x01],
                        {1: OLD, 2: IDX}, {0: 0x1000},
                        {0x1010: DATA}, k={7: 0x5A})
                self.assertEqual(m.xmm[1], ZERO)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x09, 0x8D, 0x48, 0xFF],
                        {1: OLD, 2: IDX}, {0: 0x1000},
                        {0x0FF0: DATA}, k={1: 0xFF})
                self.assertEqual(m.xmm[1], FULL)
            with self.subTest(mod=mod.__name__, op="alias-index"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x0B, 0x8D, 0xD3],
                        {2: IDX, 3: DATA}, k={3: 0x5A})
                self.assertEqual(m.xmm[2], pack(
                    [7, 0x106, 5, 0x104, 0x103, 2, 0x101, 0]))
            with self.subTest(mod=mod.__name__, op="alias-data"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x0B, 0x8D, 0xDB],
                        {2: IDX, 3: DATA}, k={3: 0x5A})
                self.assertEqual(m.xmm[3], pack(
                    [0x100, 0x106, 0x102, 0x104,
                     0x103, 0x105, 0x101, 0x107]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpermw"],
                        {1: OLD, 2: IDX, 3: DATA}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, CASES["vpermwz"],
                        {1: OLD, 2: IDX, 3: DATA}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
