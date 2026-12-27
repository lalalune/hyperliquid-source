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


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vpmovuswb xmm1, xmm2 / vpmovswb xmm1, xmm2 (EVEX.128)
CASE_US = [0x62, 0xF2, 0x7E, 0x08, 0x10, 0xD1]
CASE_S = [0x62, 0xF2, 0x7E, 0x08, 0x20, 0xD1]
# vpmovuswb xmm11, xmm10 (high registers)
HIGH = [0x62, 0x52, 0x7E, 0x08, 0x10, 0xD3]
# vpmovuswb [rcx], xmm2 and [rcx+8], xmm2 (disp8 scaled by 8)
MEM = [0x62, 0xF2, 0x7E, 0x08, 0x10, 0x11]
MEM8 = [0x62, 0xF2, 0x7E, 0x08, 0x10, 0x51, 0x01]
MEM_S = [0x62, 0xF2, 0x7E, 0x08, 0x20, 0x11]


def pack_words(words):
    return sum((w & 0xFFFF) << (16 * i) for i, w in enumerate(words))


def pack_bytes(values):
    return sum(v << (8 * i) for i, v in enumerate(values))


# Native vectors (AVX512BW/VL execution)
WORDS_A = [-32768, -129, -128, -1, 0, 127, 128, 255]
WORDS_B = [256, 1000, 32767, -2, 42, 200, -100, 300]
US_A = pack_bytes([0, 0, 0, 0, 0, 127, 128, 255])
S_A = pack_bytes([128, 128, 128, 255, 0, 127, 127, 127])
US_B = pack_bytes([255, 255, 255, 0, 42, 200, 0, 255])
S_B = pack_bytes([127, 127, 127, 254, 42, 127, 156, 127])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_US)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 ("vpmovuswb", ("x", 1), ("x", 2), 6))
                row = dec(mod, CASE_S)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovswb", ("x", 1), ("x", 2)))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 10)))
                row = dec(mod, MEM)
                self.assertEqual(row.a, ("m", 1, None, 1, 0, False))
                self.assertEqual(row.b, ("x", 2))
                row = dec(mod, MEM8)
                self.assertEqual((row.a, row.size),
                                 (("m", 1, None, 1, 8, False), 7))
                # L'L=01/10, pp none/66/F2, m-mmmm 0F/0F3A,
                # EVEX.W=1, EVEX.vvvv != 1111, EVEX.V'=0,
                # z with aaa=0, writemask aaa=1 (unsupported),
                # EVEX.b=1 (register and memory dest),
                # EVEX.R'=0 (source xmm16+), other opcode,
                # legacy prefix or REX before EVEX, VEX form
                for raw in ([0x62, 0xF2, 0x7E, 0x28, 0x10, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x48, 0x10, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x08, 0x10, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x10, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x08, 0x10, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x10, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x08, 0x10, 0xD1],
                            [0x62, 0xF2, 0xFE, 0x08, 0x10, 0xD1],
                            [0x62, 0xF2, 0x3E, 0x08, 0x10, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x00, 0x10, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x10, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x09, 0x10, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x10, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x10, 0x11],
                            [0x62, 0xE2, 0x7E, 0x08, 0x10, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x11, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x10, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x10, 0xD1],
                            [0xC4, 0xE2, 0x7E, 0x10, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="saturate"):
                m = run(mod, CASE_US, {1: (1 << 128) - 1,
                                       2: pack_words(WORDS_A)})
                self.assertEqual(m.xmm[1], US_A)
                m = run(mod, CASE_S, {2: pack_words(WORDS_A)})
                self.assertEqual(m.xmm[1], S_A)
                m = run(mod, CASE_US, {2: pack_words(WORDS_B)})
                self.assertEqual(m.xmm[1], US_B)
                m = run(mod, CASE_S, {2: pack_words(WORDS_B)})
                self.assertEqual(m.xmm[1], S_B)
                self.assertEqual(m.xmm[2], pack_words(WORDS_B))
            with self.subTest(mod=mod.__name__, op="mem-dest"):
                fill = int.from_bytes(b"\xaa" * 16, "little")
                m = run(mod, MEM, {2: pack_words(WORDS_B)},
                        {1: 0x1000}, {0x1000: fill})
                self.assertEqual(m.memory.read(0x1000, 8), US_B)
                self.assertEqual(m.memory.read(0x1008, 8),
                                 int.from_bytes(b"\xaa" * 8, "little"))
                m = run(mod, MEM8, {2: pack_words(WORDS_A)},
                        {1: 0x1000}, {0x1000: fill})
                self.assertEqual(m.memory.read(0x1008, 8), US_A)
                self.assertEqual(m.memory.read(0x1000, 8),
                                 int.from_bytes(b"\xaa" * 8, "little"))
                m = run(mod, MEM_S, {2: pack_words(WORDS_B)},
                        {1: 0x1000}, {0x1000: fill})
                self.assertEqual(m.memory.read(0x1000, 8), S_B)
            with self.subTest(mod=mod.__name__, op="high-and-alias"):
                m = run(mod, HIGH, {10: pack_words(WORDS_B)})
                self.assertEqual(m.xmm[11], US_B)
                # vpmovuswb xmm1, xmm1: dest aliases source
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x10, 0xC9],
                        {1: pack_words(WORDS_B)})
                self.assertEqual(m.xmm[1], US_B)


if __name__ == "__main__":
    unittest.main()
