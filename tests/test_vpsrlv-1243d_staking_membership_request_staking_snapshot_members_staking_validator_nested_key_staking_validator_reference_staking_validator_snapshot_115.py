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


# vpsrlvd/vpsrlvq xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpsrlvd": [0x62, 0xF2, 0x6D, 0x0B, 0x45, 0xCB],
         "vpsrlvq": [0x62, 0xF2, 0xED, 0x0B, 0x45, 0xCB],
         "vpsrlvdz": [0x62, 0xF2, 0x6D, 0x8B, 0x45, 0xCB],
         "vpsrlvqz": [0x62, 0xF2, 0xED, 0x8B, 0x45, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(32, [0xA0, 0xA1, 0xA2, 0xA3])
SRC = pack(32, [0x80000000, 0x12345678, 0xFFFFFFFF, 0x00010000])
CNT = pack(32, [1, 4, 33, 0])
OLDQ = pack(64, [0xA0A0A0A0A0A0A0A0, 0xA1A1A1A1A1A1A1A1])
SRCQ = pack(64, [0x8000000000000000, 0x123456789ABCDEF0])
CNTQ = pack(64, [1, 65])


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
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x45, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsrlvd", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x45, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsrlvd", "m", -16, 2 | (1 << 8)))
                row = dec(mod, [0x62, 0x52, 0x2D, 0x09, 0x45, 0xCB])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsrlvd", ("x", 9), ("x", 11),
                                  10 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, wrong mm, wrong opcode,
                # dest above xmm15 (R' cleared),
                # count source above xmm15 (X
                # cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x45, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x45, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4B, 0x45, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x45, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x45, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x45, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x45, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x45, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x45, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x45, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512F/VL vectors: value
            # 80000000,12345678,ffffffff,00010000
            # counts 1,4,33,0 old dest a0..a3.
            with self.subTest(mod=mod.__name__, op="vpsrlvd"):
                m = run(mod, CASES["vpsrlvd"], {1: OLD, 2: SRC, 3: CNT},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x40000000, 0xA1, 0, 0xA3]))
            with self.subTest(mod=mod.__name__, op="vpsrlvdz"):
                m = run(mod, CASES["vpsrlvdz"], {1: OLD, 2: SRC, 3: CNT},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x40000000, 0, 0, 0]))
            with self.subTest(mod=mod.__name__, op="vpsrlvd-full"):
                m = run(mod, CASES["vpsrlvd"], {1: OLD, 2: SRC, 3: CNT},
                        k={3: 0xF})
                self.assertEqual(
                    m.xmm[1],
                    pack(32, [0x40000000, 0x01234567, 0, 0x00010000]))
            with self.subTest(mod=mod.__name__, op="vpsrlvq"):
                m = run(mod, CASES["vpsrlvq"],
                        {1: OLDQ, 2: SRCQ, 3: CNTQ}, k={3: 0x1})
                self.assertEqual(
                    m.xmm[1],
                    pack(64, [0x4000000000000000,
                              0xA1A1A1A1A1A1A1A1]))
            with self.subTest(mod=mod.__name__, op="vpsrlvqz"):
                m = run(mod, CASES["vpsrlvqz"],
                        {1: OLDQ, 2: SRCQ, 3: CNTQ}, k={3: 0x1})
                self.assertEqual(
                    m.xmm[1], pack(64, [0x4000000000000000, 0]))
            with self.subTest(mod=mod.__name__, op="vpsrlvq-count65"):
                m = run(mod, CASES["vpsrlvq"],
                        {1: OLDQ, 2: SRCQ, 3: CNTQ}, k={3: 0x2})
                self.assertEqual(
                    m.xmm[1],
                    pack(64, [0xA0A0A0A0A0A0A0A0, 0]))
            with self.subTest(mod=mod.__name__, op="mem-z-k7"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x45, 0x48, 0x01],
                        {1: OLD, 2: SRC}, {0: 0x1000}, {0x1010: CNT},
                        k={7: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x40000000, 0, 0, 0]))
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x09, 0x45, 0x48, 0xFF],
                        {1: OLD, 2: SRC}, {0: 0x1000}, {0x0FF0: CNT},
                        k={1: 0xF})
                self.assertEqual(
                    m.xmm[1],
                    pack(32, [0x40000000, 0x01234567, 0, 0x00010000]))
            with self.subTest(mod=mod.__name__, op="alias-count"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x45, 0xDB],
                        {2: SRC, 3: CNT}, k={3: 0x5})
                self.assertEqual(m.xmm[3],
                                 pack(32, [0x40000000, 4, 0, 0]))
            with self.subTest(mod=mod.__name__, op="alias-value"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x45, 0xD3],
                        {2: SRC, 3: CNT}, k={3: 0x5})
                self.assertEqual(
                    m.xmm[2],
                    pack(32, [0x40000000, 0x12345678, 0, 0x00010000]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpsrlvd"], {1: OLD, 2: SRC, 3: CNT},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpsrlvqz"],
                        {1: OLDQ, 2: SRCQ, 3: CNTQ}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
