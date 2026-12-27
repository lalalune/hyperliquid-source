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


# vpmovb2m/w2m/d2m/q2m k1, xmm2 (assembler encodings)
CASES = {"vpmovb2m": [0x62, 0xF2, 0x7E, 0x08, 0x29, 0xCA],
         "vpmovw2m": [0x62, 0xF2, 0xFE, 0x08, 0x29, 0xCA],
         "vpmovd2m": [0x62, 0xF2, 0x7E, 0x08, 0x39, 0xCA],
         "vpmovq2m": [0x62, 0xF2, 0xFE, 0x08, 0x39, 0xCA]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


SRCB = sum((0x80 if i in (0, 3, 6, 9, 12, 15) else 0x7F) << (8 * i)
           for i in range(16))
SRCW = pack(16, [0x8000, 0, 0xFFFF, 1, 0x7FFF, 0x8001, 0, 0x8000])
SRCD = pack(32, [0x80000000, 1, 0xFFFFFFFF, 0x7FFFFFFF])
SRCQ = pack(64, [0x8000000000000000, 1])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("k", 1), ("x", 2), 1))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xD2, 0x7E, 0x08, 0x29, 0xFF])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmovb2m", ("k", 7), ("x", 15), 7))
                row = dec(mod, [0x62, 0xF2, 0xFE, 0x08, 0x39, 0xC0])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmovq2m", ("k", 0), ("x", 0), 0))
                # aaa!=0, z=1, 256-bit, 512-bit,
                # broadcast, V' cleared, vvvv not
                # 1111, wrong pp (66), U=0, wrong
                # mm (0F and 0F3A), wrong opcode
                # (vpmovm2b 28), dest above k7
                # (R cleared, R' cleared), source
                # above xmm15 (X cleared), memory
                # source (mod!=3).
                for raw in ([0x62, 0xF2, 0x7E, 0x09, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x88, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x28, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x48, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x18, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x00, 0x29, 0xCA],
                            [0x62, 0xF2, 0x76, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7A, 0x08, 0x29, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0xF3, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x28, 0xCA],
                            [0x62, 0x72, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0xE2, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0xB2, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x29, 0x0A]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512BW/DQ/VL vectors;
            # dest k preset to 0xFFFF so bits
            # above the lane count prove cleared.
            for name, src, want in (("vpmovb2m", SRCB, 0x9249),
                                    ("vpmovw2m", SRCW, 0xA5),
                                    ("vpmovd2m", SRCD, 0x5),
                                    ("vpmovq2m", SRCQ, 0x1)):
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, CASES[name], {2: src}, k={1: 0xFFFF})
                    self.assertEqual(m.k[1], want)
                    self.assertEqual(m.xmm[2], src)
            with self.subTest(mod=mod.__name__, op="k7-xmm15"):
                m = run(mod, [0x62, 0xD2, 0x7E, 0x08, 0x29, 0xFF],
                        {15: SRCB}, k={7: 0xFFFF, 1: 0x1234})
                self.assertEqual((m.k[7], m.k[1]), (0x9249, 0x1234))
            with self.subTest(mod=mod.__name__, op="k0-xmm0-q"):
                m = run(mod, [0x62, 0xF2, 0xFE, 0x08, 0x39, 0xC0],
                        {0: pack(64, [1, 0x8000000000000000])},
                        k={0: 0xFFFF})
                self.assertEqual(m.k[0], 0x2)
            with self.subTest(mod=mod.__name__, op="all-clear"):
                m = run(mod, CASES["vpmovb2m"], {2: 0}, k={1: 0xFFFF})
                self.assertEqual(m.k[1], 0)
            with self.subTest(mod=mod.__name__, op="all-set"):
                m = run(mod, CASES["vpmovw2m"],
                        {2: (1 << 128) - 1}, k={1: 0})
                self.assertEqual(m.k[1], 0xFF)


if __name__ == "__main__":
    unittest.main()
