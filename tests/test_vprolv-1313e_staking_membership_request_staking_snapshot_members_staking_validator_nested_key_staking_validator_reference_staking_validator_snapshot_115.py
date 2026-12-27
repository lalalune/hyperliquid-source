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


# vprolvd/vprolvq xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vprolvd": [0x62, 0xF2, 0x6D, 0x0B, 0x15, 0xCB],
         "vprolvq": [0x62, 0xF2, 0xED, 0x0B, 0x15, 0xCB],
         "vprolvdz": [0x62, 0xF2, 0x6D, 0x8B, 0x15, 0xCB],
         "vprolvqz": [0x62, 0xF2, 0xED, 0x8B, 0x15, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(32, [0xA0, 0xA1, 0xA2, 0xA3])
# data lanes and count lanes (counts 0, 32, 33, 31:
# masked to 5 bits, so 32 -> 0 and 33 -> 1)
SRC1 = pack(32, [0x80000001, 0x12345678, 0xDEADBEEF, 0x00000001])
SRC2 = pack(32, [0, 32, 33, 31])
ROL = [0x80000001, 0x12345678, 0xBD5B7DDF, 0x80000000]
# qword data/counts (counts 64 -> 0, 65 -> 1 masked 6 bits)
QOLD = pack(64, [0xA0, 0xA1])
QSRC1 = pack(64, [0x8000000000000001, 0x0123456789ABCDEF])
QSRC2 = pack(64, [64, 65])
QROL = [0x8000000000000001, 0x02468ACF13579BDE]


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
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x15, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vprolvd", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x15, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vprolvd", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, wrong mm (0F3A, 0F, none),
                # wrong opcode, dest above xmm15
                # (R' cleared), second source above
                # xmm15 (X cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x15, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x15, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4B, 0x15, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x15, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x15, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x15, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x15, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x15, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x15, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x15, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x15, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x15, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512F/VL vectors: data
            # 80000001,12345678,deadbeef,1,
            # counts 0,32,33,31 (masked 31),
            # old dest a0..a3.
            with self.subTest(mod=mod.__name__, op="vprolvd"):
                m = run(mod, CASES["vprolvd"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(32, [ROL[0], 0xA1, ROL[2], 0xA3]))
            with self.subTest(mod=mod.__name__, op="vprolvdz"):
                m = run(mod, CASES["vprolvdz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [ROL[0], 0, ROL[2], 0]))
            with self.subTest(mod=mod.__name__, op="vprolvq"):
                m = run(mod, CASES["vprolvq"], {1: QOLD, 2: QSRC1, 3: QSRC2},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1], pack(64, [QROL[0], 0xA1]))
            with self.subTest(mod=mod.__name__, op="vprolvqz"):
                m = run(mod, CASES["vprolvqz"], {1: QOLD, 2: QSRC1, 3: QSRC2},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1], pack(64, [QROL[0], 0]))
            with self.subTest(mod=mod.__name__, op="vprolvqz-lane1"):
                m = run(mod, CASES["vprolvqz"], {1: QOLD, 2: QSRC1, 3: QSRC2},
                        k={3: 0x2})
                self.assertEqual(m.xmm[1], pack(64, [0, QROL[1]]))
            with self.subTest(mod=mod.__name__, op="vprolvd-extremes"):
                m = run(mod, CASES["vprolvd"],
                        {1: OLD,
                         2: pack(32, [0xFFFFFFFF, 0, 0x80000000, 7]),
                         3: pack(32, [1, 31, 32, 255])}, k={3: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0xFFFFFFFF, 0, 0x80000000,
                                           0x80000003]))
            with self.subTest(mod=mod.__name__, op="vprolvq-extremes"):
                m = run(mod, CASES["vprolvq"],
                        {1: OLD,
                         2: pack(64, [0xFFFFFFFFFFFFFFFF,
                                       0x8000000000000001]),
                         3: pack(64, [63, 64])}, k={3: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack(64, [0xFFFFFFFFFFFFFFFF,
                                           0x8000000000000001]))
            with self.subTest(mod=mod.__name__, op="mem-d-z-k7"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x15, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [ROL[0], 0, ROL[2], 0]))
            with self.subTest(mod=mod.__name__, op="mem-d-negdisp"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x09, 0x15, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2},
                        k={1: 0xF})
                self.assertEqual(m.xmm[1], pack(32, ROL))
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x15, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[3],
                                 pack(32, [ROL[0], 32, ROL[2], 31]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x15, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[2],
                                 pack(32, [ROL[0], 0x12345678, ROL[2], 1]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vprolvd"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)


if __name__ == "__main__":
    unittest.main()
