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


# vpavgb/vpavgw xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpavgb": [0x62, 0xF1, 0x6D, 0x0B, 0xE0, 0xCB],
         "vpavgw": [0x62, 0xF1, 0x6D, 0x0B, 0xE3, 0xCB],
         "vpavgbz": [0x62, 0xF1, 0x6D, 0x8B, 0xE0, 0xCB],
         "vpavgwz": [0x62, 0xF1, 0x6D, 0x8B, 0xE3, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(8, [0xA0 + i for i in range(16)])
# Bytes first 0,1,255,10,10,255,0,100 then
# 0; second 1,1,255,11,10,0,0,101 then 0.
# Rounded averages (a+b+1)>>1:
# 1,1,255,11,10,128,0,101 then 0.
SRC1 = pack(8, [0, 1, 255, 10, 10, 255, 0, 100] + [0] * 8)
SRC2 = pack(8, [1, 1, 255, 11, 10, 0, 0, 101] + [0] * 8)
WOLD = pack(16, [0xA0 + i for i in range(8)])
WSRC1 = pack(16, [0, 1, 65535, 10, 65535, 0, 1000, 3])
WSRC2 = pack(16, [1, 1, 65535, 11, 0, 0, 1001, 4])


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
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xE0, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpavgb", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xE0, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpavgb", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp
                # (F3, none), U=0, wrong mm (0F38,
                # 0F3A, none), wrong opcode, E0/E3
                # with W=1, dest above xmm15
                # (R' cleared), second source above
                # xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xE0, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xE0, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xE0, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xE0, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xE0, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xE0, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0B, 0xE0, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xE0, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xE0, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xE0, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xE0, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xE0, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xE3, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xE0, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xE0, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors: byte mask
            # 0x55, word mask 0x5, old a0..;
            # full-mask averages listed above and
            # word 1,1,65535,11,32768,0,1001,4.
            with self.subTest(mod=mod.__name__, op="vpavgb"):
                m = run(mod, CASES["vpavgb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x55})
                self.assertEqual(m.xmm[1], pack(8,
                    [1, 0xA1, 255, 0xA3, 10, 0xA5, 0, 0xA7]
                    + [0xA8 + i for i in range(8)]))
            with self.subTest(mod=mod.__name__, op="vpavgbz"):
                m = run(mod, CASES["vpavgbz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x55})
                self.assertEqual(m.xmm[1], pack(8,
                    [1, 0, 255, 0, 10, 0, 0, 0] + [0] * 8))
            with self.subTest(mod=mod.__name__, op="vpavgw"):
                m = run(mod, CASES["vpavgw"], {1: WOLD, 2: WSRC1, 3: WSRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(16,
                    [1, 0xA1, 65535, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7]))
            with self.subTest(mod=mod.__name__, op="vpavgwz"):
                m = run(mod, CASES["vpavgwz"], {1: WOLD, 2: WSRC1, 3: WSRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(16,
                    [1, 0, 65535, 0, 0, 0, 0, 0]))
            with self.subTest(mod=mod.__name__, op="vpavgb-full"):
                m = run(mod, CASES["vpavgb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], pack(8,
                    [1, 1, 255, 11, 10, 128, 0, 101] + [0] * 8))
            with self.subTest(mod=mod.__name__, op="vpavgw-full"):
                m = run(mod, CASES["vpavgw"], {1: WOLD, 2: WSRC1, 3: WSRC2},
                        k={3: 0xFF})
                self.assertEqual(m.xmm[1], pack(16,
                    [1, 1, 65535, 11, 32768, 0, 1001, 4]))
            with self.subTest(mod=mod.__name__, op="mem-b-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xE0, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0x55})
                self.assertEqual(m.xmm[1], pack(8,
                    [1, 0, 255, 0, 10, 0, 0, 0] + [0] * 8))
            with self.subTest(mod=mod.__name__, op="mem-b-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xE0, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2},
                        k={1: 0xFFFF})
                self.assertEqual(m.xmm[1], pack(8,
                    [1, 1, 255, 11, 10, 128, 0, 101] + [0] * 8))
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xE0, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x55})
                self.assertEqual(m.xmm[3], pack(8,
                    [1, 1, 255, 11, 10, 0, 0, 101] + [0] * 8))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xE0, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x55})
                self.assertEqual(m.xmm[2], pack(8,
                    [1, 1, 255, 10, 10, 255, 0, 100] + [0] * 8))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpavgb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)


if __name__ == "__main__":
    unittest.main()
