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


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm, k=None):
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
    machine.step(dec(mod, raw))
    return machine


# vpmovd2m k1, xmm2 (W=0); vpmovq2m k1, xmm2 (W=1)
CASES = {"vpmovd2m": [0x62, 0xF2, 0x7E, 0x08, 0x39, 0xCA],
         "vpmovq2m": [0x62, 0xF2, 0xFE, 0x08, 0x39, 0xCA]}


def packb(lanes):
    return sum((v & 0xFF) << (8 * i)
               for i, v in enumerate(lanes))


# bytes 10 81 12 ff 14..17 7f 19..1e 80 (native vector)
SRC = packb([0x10, 0x81, 0x12, 0xFF, 0x14, 0x15, 0x16, 0x17,
             0x7F, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x80])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b), (("k", 1), ("x", 2)))
            with self.subTest(mod=mod.__name__):
                # k7 dest, xmm15 source (B cleared)
                row = dec(mod, [0x62, 0xD2, 0x7E, 0x08, 0x39, 0xFF])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovd2m", ("k", 7), ("x", 15)))
                # k0 dest, xmm0 source, W=1
                row = dec(mod, [0x62, 0xF2, 0xFE, 0x08, 0x39, 0xC0])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovq2m", ("k", 0), ("x", 0)))
                # Rejected (native #UD unless
                # noted): writemask aaa=3, z=1,
                # 256-bit, 512-bit, broadcast,
                # vvvv != 1111, V' cleared,
                # R cleared, R' cleared, wrong
                # pp (none/66/F2), U=0, wrong
                # mm (0F/0F3A/none), wrong
                # opcode (38 is vpmovm2d/q, 29 is
                # vpmovb2m/w2m), memory
                # r/m (mod != 3), source above
                # xmm15 (X cleared, emulator
                # limit).
                for raw in ([0x62, 0xF2, 0x7E, 0x0B, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x88, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x28, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x48, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x18, 0x39, 0xCA],
                            [0x62, 0xF2, 0x06, 0x08, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x00, 0x39, 0xCA],
                            [0x62, 0x72, 0x7E, 0x08, 0x39, 0xCA],
                            [0x62, 0xE2, 0x7E, 0x08, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x08, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7A, 0x08, 0x39, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x39, 0xCA],
                            [0x62, 0xF3, 0x7E, 0x08, 0x39, 0xCA],
                            [0x62, 0xF0, 0x7E, 0x08, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x38, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x39, 0x08],
                            [0x62, 0xB2, 0x7E, 0x08, 0x39, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified: SRC sign bits
            # give d2m k=0x9, q2m k=0x2,
            # with k preset to all ones so
            # zeroing of the rest is proven.
            with self.subTest(mod=mod.__name__, op="d2m"):
                m = run(mod, CASES["vpmovd2m"], {2: SRC},
                        k={1: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.k[1], 0x9)
            with self.subTest(mod=mod.__name__, op="q2m"):
                m = run(mod, CASES["vpmovq2m"], {2: SRC},
                        k={1: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.k[1], 0x2)
            with self.subTest(mod=mod.__name__, op="d2m-all"):
                m = run(mod, CASES["vpmovd2m"], {2: (1 << 128) - 1})
                self.assertEqual(m.k[1], 0xF)
            with self.subTest(mod=mod.__name__, op="q2m-all"):
                m = run(mod, CASES["vpmovq2m"], {2: (1 << 128) - 1})
                self.assertEqual(m.k[1], 0x3)
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, CASES["vpmovd2m"], {2: 0},
                        k={1: 0xFFFF})
                self.assertEqual(m.k[1], 0)
                m = run(mod, CASES["vpmovq2m"], {2: 0x7FFFFFFFFFFFFFFF},
                        k={1: 0xFF})
                self.assertEqual(m.k[1], 0)
            with self.subTest(mod=mod.__name__, op="k7-xmm15"):
                m = run(mod, [0x62, 0xD2, 0x7E, 0x08, 0x39, 0xFF],
                        {15: SRC}, k={7: 0xFFFF})
                self.assertEqual(m.k[7], 0x9)
            with self.subTest(mod=mod.__name__, op="k0"):
                m = run(mod, [0x62, 0xF2, 0xFE, 0x08, 0x39, 0xC0],
                        {0: SRC}, k={0: 0xFF})
                self.assertEqual(m.k[0], 0x2)


if __name__ == "__main__":
    unittest.main()
