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


# vpalignr xmm1{k3}, xmm2, xmm3, 5 and {z} form
CASES = {"vpalignr": [0x62, 0xF3, 0x6D, 0x0B, 0x0F, 0xCB, 0x05],
         "vpalignrz": [0x62, 0xF3, 0x6D, 0x8B, 0x0F, 0xCB, 0x05]}


def pack(lanes):
    return sum((v & 0xFF) << (8 * i) for i, v in enumerate(lanes))


# Native-verified vectors: first source (EVEX.vvvv) bytes
# 16..31 are the high half of the concatenation, second
# source (r/m) bytes 0..15 the low half; imm8=5 selects
# concatenation bytes 5..20.
OLD = pack([0xA0 + i for i in range(16)])
SRC1 = pack([16 + i for i in range(16)])
SRC2 = pack([i for i in range(16)])
FULL5 = pack([5 + i for i in range(16)])
MERGE5 = pack([160, 6, 162, 8, 9, 165, 11, 167,
               168, 14, 170, 16, 17, 173, 19, 175])
ZERO5 = pack([0, 6, 0, 8, 9, 0, 11, 0,
              0, 14, 0, 16, 17, 0, 19, 0])
CC5 = 2 | (3 << 8) | (5 << 24)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, "vpalignr")
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3), CC5 | z))
            with self.subTest(mod=mod.__name__):
                # W=1 is ignored by this encoding.
                row = dec(mod, [0x62, 0xF3, 0xED, 0x0B, 0x0F, 0xCB, 0x05])
                self.assertEqual((row.op, row.cc), ("vpalignr", CC5))
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x8F, 0x0F, 0x48, 0x01, 0x05])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpalignr", "m", 16,
                                  2 | (7 << 8) | (1 << 16) | (5 << 24)))
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x09, 0x0F, 0x48, 0xFF, 0x10])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpalignr", "m", -16,
                                  2 | (1 << 8) | (16 << 24)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast/rounding b=1, V'
                # cleared, wrong pp, U=0, wrong
                # mm (0F38, 0F, none), wrong
                # opcode (0E/10), dest above
                # xmm15 (R' cleared), second
                # source above xmm15 (X cleared).
                for raw in ([0x62, 0xF3, 0x6D, 0x08, 0x0F, 0xCB, 0x05],
                            [0x62, 0xF3, 0x6D, 0x2B, 0x0F, 0xCB, 0x05],
                            [0x62, 0xF3, 0x6D, 0x4B, 0x0F, 0xCB, 0x05],
                            [0x62, 0xF3, 0x6D, 0x1B, 0x0F, 0xCB, 0x05],
                            [0x62, 0xF3, 0x6D, 0x03, 0x0F, 0xCB, 0x05],
                            [0x62, 0xF3, 0x6E, 0x0B, 0x0F, 0xCB, 0x05],
                            [0x62, 0xF3, 0x69, 0x0B, 0x0F, 0xCB, 0x05],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x0F, 0xCB, 0x05],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x0F, 0xCB, 0x05],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x0F, 0xCB, 0x05],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x0E, 0xCB, 0x05],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x10, 0xCB, 0x05],
                            [0x62, 0xE3, 0x6D, 0x0B, 0x0F, 0xCB, 0x05],
                            [0x62, 0xB3, 0x6D, 0x0B, 0x0F, 0xCB, 0x05]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="merging"):
                m = run(mod, CASES["vpalignr"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x5A5A})
                self.assertEqual(m.xmm[1], MERGE5)
            with self.subTest(mod=mod.__name__, op="zeroing"):
                m = run(mod, CASES["vpalignrz"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x5A5A})
                self.assertEqual(m.xmm[1], ZERO5)
            with self.subTest(mod=mod.__name__, op="full-imm5"):
                m = run(mod, CASES["vpalignr"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], FULL5)
            with self.subTest(mod=mod.__name__, op="imm0"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x0F, 0xCB, 0x00],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], SRC2)
            with self.subTest(mod=mod.__name__, op="imm16"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x0F, 0xCB, 0x10],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], SRC1)
            with self.subTest(mod=mod.__name__, op="imm31"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x0F, 0xCB, 0x1F],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], pack([31] + [0] * 15))
            with self.subTest(mod=mod.__name__, op="imm32-255"):
                for imm in (0x20, 0xFF):
                    m = run(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x0F, 0xCB, imm],
                            {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xFFFF})
                    self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="mem-z-k7"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x8F, 0x0F, 0x48, 0x01, 0x05],
                        {1: OLD, 2: SRC1}, {0: 0x1000},
                        {0x1010: SRC2}, k={7: 0x5A5A})
                self.assertEqual(m.xmm[1], ZERO5)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x09, 0x0F, 0x48, 0xFF, 0x10],
                        {1: OLD, 2: SRC1}, {0: 0x1000},
                        {0x0FF0: SRC2}, k={1: 0xFFFF})
                self.assertEqual(m.xmm[1], SRC1)
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x0F, 0xDB, 0x05],
                        {2: SRC1, 3: SRC2}, k={3: 0x5A5A})
                self.assertEqual(m.xmm[3], pack(
                    [0, 6, 2, 8, 9, 5, 11, 7,
                     8, 14, 10, 16, 17, 13, 19, 15]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x0F, 0xD3, 0x05],
                        {2: SRC1, 3: SRC2}, k={3: 0x5A5A})
                self.assertEqual(m.xmm[2], pack(
                    [16, 6, 18, 8, 9, 21, 11, 23,
                     24, 14, 26, 16, 17, 29, 19, 31]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpalignr"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, CASES["vpalignrz"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
