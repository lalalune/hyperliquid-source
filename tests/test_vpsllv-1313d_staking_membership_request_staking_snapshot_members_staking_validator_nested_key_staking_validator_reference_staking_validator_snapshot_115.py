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


# vpsllvd/vpsllvq xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpsllvd": [0x62, 0xF2, 0x6D, 0x0B, 0x47, 0xCB],
         "vpsllvq": [0x62, 0xF2, 0xED, 0x0B, 0x47, 0xCB],
         "vpsllvdz": [0x62, 0xF2, 0x6D, 0x8B, 0x47, 0xCB],
         "vpsllvqz": [0x62, 0xF2, 0xED, 0x8B, 0x47, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(32, [0xA0, 0xA1, 0xA2, 0xA3])
SRC1 = pack(32, [1, 3, 5, 7])
SRC2 = pack(32, [0, 1, 2, 3])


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
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x47, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsllvd", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x47, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsllvd", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, wrong mm (0F3A, 0F, none),
                # wrong opcode, dest above xmm15
                # (R' cleared), second source above
                # xmm15 (X cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x47, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x47, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4B, 0x47, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x47, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x47, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x47, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x47, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x47, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x47, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x47, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x47, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x47, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512F/VL vectors: values
            # 1,3,5,7, counts 0,1,2,3, old
            # dest a0..a3.
            with self.subTest(mod=mod.__name__, op="vpsllvd"):
                m = run(mod, CASES["vpsllvd"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(32, [1, 0xA1, 20, 0xA3]))
            with self.subTest(mod=mod.__name__, op="vpsllvdz"):
                m = run(mod, CASES["vpsllvdz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [1, 0, 20, 0]))
            with self.subTest(mod=mod.__name__, op="vpsllvq"):
                m = run(mod, CASES["vpsllvq"],
                        {1: pack(64, [0xA0, 0xA1]),
                         2: pack(64, [1, 3]),
                         3: pack(64, [63, 1])}, k={3: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack(64, [1 << 63, 0xA1]))
            with self.subTest(mod=mod.__name__, op="vpsllvqz"):
                m = run(mod, CASES["vpsllvqz"],
                        {1: pack(64, [0xA0, 0xA1]),
                         2: pack(64, [1, 3]),
                         3: pack(64, [63, 1])}, k={3: 0x1})
                self.assertEqual(m.xmm[1], pack(64, [1 << 63, 0]))
            with self.subTest(mod=mod.__name__, op="vpsllvd-counts"):
                # Count at/above width yields 0,
                # not a 5-bit-masked shift: native
                # counts 32,33,63,0xffffffff -> 0.
                m = run(mod, CASES["vpsllvd"],
                        {1: OLD,
                         2: pack(32, [1, 1, 1, 1]),
                         3: pack(32, [32, 33, 63, 0xFFFFFFFF])},
                        k={3: 0xF})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, CASES["vpsllvd"],
                        {1: OLD,
                         2: pack(32, [1, 0x80000000, 3, 0xFFFFFFFF]),
                         3: pack(32, [31, 1, 30, 0])}, k={3: 0xF})
                self.assertEqual(
                    m.xmm[1],
                    pack(32, [0x80000000, 0, 0xC0000000, 0xFFFFFFFF]))
            with self.subTest(mod=mod.__name__, op="vpsllvq-counts"):
                # Native qword counts 64,65 and
                # 127,all-ones -> 0.
                for counts in ([64, 65],
                               [127, 0xFFFFFFFFFFFFFFFF]):
                    m = run(mod, CASES["vpsllvq"],
                            {1: OLD,
                             2: pack(64, [1, 1]),
                             3: pack(64, counts)}, k={3: 0x3})
                    self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="mem-d-z-k7"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x47, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [1, 0, 20, 0]))
            with self.subTest(mod=mod.__name__, op="mem-d-negdisp"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x09, 0x47, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2},
                        k={1: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack(32, [1, 6, 20, 56]))
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x47, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[3],
                                 pack(32, [1, 1, 20, 3]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x47, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[2],
                                 pack(32, [1, 3, 20, 7]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpsllvd"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)


if __name__ == "__main__":
    unittest.main()
