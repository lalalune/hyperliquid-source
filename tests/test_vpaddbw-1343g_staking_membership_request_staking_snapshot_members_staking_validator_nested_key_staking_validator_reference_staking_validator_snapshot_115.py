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


# vpaddb/vpaddw xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpaddb": [0x62, 0xF1, 0x6D, 0x0B, 0xFC, 0xCB],
         "vpaddw": [0x62, 0xF1, 0x6D, 0x0B, 0xFD, 0xCB],
         "vpaddbz": [0x62, 0xF1, 0x6D, 0x8B, 0xFC, 0xCB],
         "vpaddwz": [0x62, 0xF1, 0x6D, 0x8B, 0xFD, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


# Native-verified vectors.  Byte lanes: first
# 200,10,255,1,128,0,50,... second
# 100,20,2,255,128,7,1,... (wrapping sums
# 44,30,1,0,0,7,51,...), old dest a0..af,
# mask 0x5a3c (16 byte lanes, bits 0-15).
OLD = pack(8, [0xA0 + i for i in range(16)])
SRC1 = pack(8, [200, 10, 255, 1, 128, 0, 50, 60,
                70, 80, 90, 100, 110, 120, 130, 140])
SRC2 = pack(8, [100, 20, 2, 255, 128, 7, 1, 2,
                3, 4, 5, 6, 7, 8, 9, 10])
B_MERGE = pack(8, [0xA0, 0xA1, 0x01, 0x00, 0x00, 0x07,
                   0xA6, 0xA7, 0xA8, 0x54, 0xAA, 0x6A,
                   0x75, 0xAD, 0x8B, 0xAF])
B_ZERO = pack(8, [0, 0, 0x01, 0, 0, 0x07, 0, 0,
                  0, 0x54, 0, 0x6A, 0x75, 0, 0x8B, 0])
# Word lanes: first 60000,10,65535,1,32768,0,
# 1000,2000 second 10000,20,2,65535,32768,7,1,2
# (wrapping sums 4464,30,1,0,0,7,1001,2002),
# old dest a000..a007, mask 0xa5 (8 word lanes,
# bits 0-7; high mask bits ignored).
WOLD = pack(16, [0xA000 + i for i in range(8)])
WSRC1 = pack(16, [60000, 10, 65535, 1, 32768, 0, 1000, 2000])
WSRC2 = pack(16, [10000, 20, 2, 65535, 32768, 7, 1, 2])
W_MERGE = pack(16, [0x1170, 0xA001, 0x0001, 0xA003,
                    0xA004, 0x0007, 0xA006, 0x07D2])
W_ZERO = pack(16, [0x1170, 0, 0x0001, 0, 0, 0x0007, 0, 0x07D2])
W_ALL = pack(16, [0x1170, 30, 0x0001, 0, 0, 0x0007, 1001, 2002])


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
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpaddb", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xFD, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpaddw", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, W=1, wrong mm (0F38, 0F3A,
                # none), wrong opcode, dest above
                # xmm15 (R' cleared), second source
                # above xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xFD, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xFC, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xFC, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpaddb"):
                m = run(mod, CASES["vpaddb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5A3C})
                self.assertEqual(m.xmm[1], B_MERGE)
            with self.subTest(mod=mod.__name__, op="vpaddbz"):
                m = run(mod, CASES["vpaddbz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5A3C})
                self.assertEqual(m.xmm[1], B_ZERO)
            with self.subTest(mod=mod.__name__, op="vpaddw"):
                m = run(mod, CASES["vpaddw"], {1: WOLD, 2: WSRC1, 3: WSRC2},
                        k={3: 0xA5})
                self.assertEqual(m.xmm[1], W_MERGE)
            with self.subTest(mod=mod.__name__, op="vpaddwz-highmask"):
                # Word mask is 8 lanes (bits 0-7);
                # high mask bits must not leak in.
                m = run(mod, CASES["vpaddwz"], {1: WOLD, 2: WSRC1, 3: WSRC2},
                        k={3: 0xFFA5})
                self.assertEqual(m.xmm[1], W_ZERO)
            with self.subTest(mod=mod.__name__, op="mem-b-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xFC, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0x5A3C})
                self.assertEqual(m.xmm[1], B_ZERO)
            with self.subTest(mod=mod.__name__, op="mem-w-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xFD, 0x48, 0xFF],
                        {1: WOLD, 2: WSRC1}, {0: 0x1000}, {0x0FF0: WSRC2},
                        k={1: 0xFF})
                self.assertEqual(m.xmm[1], W_ALL)
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xFC, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x5A3C})
                exp = pack(8, [(SRC2 >> (8 * i)) & 0xFF
                               if not (0x5A3C >> i) & 1
                               else (B_MERGE >> (8 * i)) & 0xFF
                               for i in range(16)])
                self.assertEqual(m.xmm[3], exp)
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xFD, 0xD3],
                        {2: WSRC1, 3: WSRC2}, k={3: 0xA5})
                exp = pack(16, [(WSRC1 >> (16 * i)) & 0xFFFF
                                if not (0xA5 >> i) & 1
                                else (W_MERGE >> (16 * i)) & 0xFFFF
                                for i in range(8)])
                self.assertEqual(m.xmm[2], exp)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpaddb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, CASES["vpaddwz"], {1: WOLD, 2: WSRC1, 3: WSRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
