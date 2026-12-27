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


# vpminub/vpmaxub xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpminub": [0x62, 0xF1, 0x6D, 0x0B, 0xDA, 0xCB],
         "vpmaxub": [0x62, 0xF1, 0x6D, 0x0B, 0xDE, 0xCB],
         "vpminubz": [0x62, 0xF1, 0x6D, 0x8B, 0xDA, 0xCB],
         "vpmaxubz": [0x62, 0xF1, 0x6D, 0x8B, 0xDE, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


# Native-verified vectors (see PR body).
OLD = pack(8, [0xA0 + i for i in range(16)])
SRC1 = pack(8, [0, 5, 255, 10, 100, 3, 128, 1,
                255, 0, 7, 7, 200, 200, 1, 0])
SRC2 = pack(8, [1, 5, 1, 20, 50, 10, 255, 0,
                255, 1, 0, 8, 199, 201, 0, 0])
BMERGE = pack(8, [160, 5, 162, 10, 50, 165, 128, 167,
                  168, 0, 170, 7, 199, 173, 0, 175])
BZERO = pack(8, [0, 5, 0, 10, 50, 0, 128, 0,
                 0, 0, 0, 7, 199, 0, 0, 0])
MAXMERGE = pack(8, [160, 5, 162, 20, 100, 165, 255, 167,
                    168, 1, 170, 8, 200, 173, 1, 175])
MAXZERO = pack(8, [0, 5, 0, 20, 100, 0, 255, 0,
                   0, 1, 0, 8, 200, 0, 1, 0])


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
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xDE, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpmaxub", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xDA, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpminub", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, W=1,
                # wrong pp, U=0, wrong mm (0F38,
                # 0F3A, none), wrong opcode, dest
                # above xmm15 (R' cleared), second
                # source above xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xDA, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xDA, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xDA, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xDA, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xDA, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xDA, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xDA, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xDA, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xDA, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xDA, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xDA, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xDA, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xDA, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpminub"):
                m = run(mod, CASES["vpminub"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x5A5A})
                self.assertEqual(m.xmm[1], BMERGE)
            with self.subTest(mod=mod.__name__, op="vpminubz"):
                m = run(mod, CASES["vpminubz"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x5A5A})
                self.assertEqual(m.xmm[1], BZERO)
            with self.subTest(mod=mod.__name__, op="vpmaxub"):
                m = run(mod, CASES["vpmaxub"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x5A5A})
                self.assertEqual(m.xmm[1], MAXMERGE)
            with self.subTest(mod=mod.__name__, op="vpmaxubz"):
                m = run(mod, CASES["vpmaxubz"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x5A5A})
                self.assertEqual(m.xmm[1], MAXZERO)
            with self.subTest(mod=mod.__name__, op="mem-max-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xDE, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000},
                        {0x1010: SRC2}, k={7: 0x5A5A})
                self.assertEqual(m.xmm[1], MAXZERO)
            with self.subTest(mod=mod.__name__, op="mem-min-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xDA, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000},
                        {0x0FF0: SRC2}, k={1: 0xFFFF})
                self.assertEqual(m.xmm[1], pack(
                    8, [0, 5, 1, 10, 50, 3, 128, 0,
                        255, 0, 0, 7, 199, 200, 0, 0]))
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xDA, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x5A5A})
                self.assertEqual(m.xmm[3], pack(
                    8, [1, 5, 1, 10, 50, 10, 128, 0,
                        255, 0, 0, 7, 199, 201, 0, 0]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xDE, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x5A5A})
                self.assertEqual(m.xmm[2], pack(
                    8, [0, 5, 255, 20, 100, 3, 255, 1,
                        255, 1, 7, 8, 200, 200, 1, 0]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpminub"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)


if __name__ == "__main__":
    unittest.main()
