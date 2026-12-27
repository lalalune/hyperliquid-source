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


# vpmaddwd xmm1{k3}, xmm2, xmm3 and {z} form
CASES = {"vpmaddwd": [0x62, 0xF1, 0x6D, 0x0B, 0xF5, 0xCB],
         "vpmaddwdz": [0x62, 0xF1, 0x6D, 0x8B, 0xF5, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(32, [0xA0, 0xA1, 0xA2, 0xA3])
# Signed words, native-verified: first
# -32768,32767,-1,2,-32768,-32768,100,-100;
# second -32768,2,-1,3,-1,-32768,300,200;
# dword sums 0x4000FFFE,7,0x40008000,10000.
SRC1 = pack(16, [0x8000, 0x7FFF, 0xFFFF, 2,
                 0x8000, 0x8000, 100, 0xFF9C])
SRC2 = pack(16, [0x8000, 2, 0xFFFF, 3,
                 0xFFFF, 0x8000, 300, 200])
FULL = pack(32, [0x4000FFFE, 7, 0x40008000, 10000])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, "vpmaddwd")
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xF5, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpmaddwd", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xF5, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpmaddwd", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, W=1,
                # wrong pp, U=0, wrong mm (0F38,
                # 0F3A, none), wrong opcode, dest
                # above xmm15 (R' cleared), second
                # source above xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xF5, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xF5, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xF5, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xF5, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xF4, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xF5, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xF5, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="merging"):
                m = run(mod, CASES["vpmaddwd"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x4000FFFE, 0xA1,
                                           0x40008000, 0xA3]))
            with self.subTest(mod=mod.__name__, op="zeroing"):
                m = run(mod, CASES["vpmaddwdz"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x4000FFFE, 0,
                                           0x40008000, 0]))
            with self.subTest(mod=mod.__name__, op="full-mask"):
                m = run(mod, CASES["vpmaddwd"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xF})
                self.assertEqual(m.xmm[1], FULL)
            with self.subTest(mod=mod.__name__, op="overflow"):
                # Both word pairs -32768 x -32768:
                # sum wraps to 0x80000000 per lane.
                m = run(mod, CASES["vpmaddwd"],
                        {1: OLD, 2: pack(16, [0x8000] * 8),
                         3: pack(16, [0x8000] * 8)}, k={3: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x80000000] * 4))
            with self.subTest(mod=mod.__name__, op="mem-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xF5, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000},
                        {0x1010: SRC2}, k={7: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x4000FFFE, 0,
                                           0x40008000, 0]))
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xF5, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000},
                        {0x0FF0: SRC2}, k={1: 0xF})
                self.assertEqual(m.xmm[1], FULL)
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xF5, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[3],
                                 pack(32, [0x4000FFFE, SRC2 >> 32 & 0xFFFFFFFF,
                                           0x40008000, SRC2 >> 96]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xF5, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[2],
                                 pack(32, [0x4000FFFE, SRC1 >> 32 & 0xFFFFFFFF,
                                           0x40008000, SRC1 >> 96]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpmaddwd"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)


if __name__ == "__main__":
    unittest.main()
