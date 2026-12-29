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


# vpmulhuw xmm1, xmm2, xmm3 / xmm11, xmm10, xmm9 (EVEX)
REG = [0x62, 0xF1, 0x6D, 0x08, 0xE4, 0xCB]
REG_W1 = [0x62, 0xF1, 0xED, 0x08, 0xE4, 0xCB]
HIGH = [0x62, 0x51, 0x2D, 0x08, 0xE4, 0xD9]
# vpmulhuw xmm1, xmm2, [rcx] / [rcx+16] disp8=1 / [rcx+r8]
MEM = [0x62, 0xF1, 0x6D, 0x08, 0xE4, 0x09]
MEM16 = [0x62, 0xF1, 0x6D, 0x08, 0xE4, 0x49, 0x01]
SIB = [0x62, 0xB1, 0x6D, 0x08, 0xE4, 0x0C, 0x01]

def pack(*lanes):
    return sum((lane & 0xFFFF) << (16 * i) for i, lane in enumerate(lanes))

SRC1 = pack(0xFFFF, 0x8000, 100, 0, 0x1234, 2, 0xFF00, 0x0101)
SRC2 = pack(0xFFFF, 2, 300, 0xFFFF, 0x1000, 0x8000, 0x0100, 0x0101)
# Native-verified high-word vectors (src1, src2, result)
CASES = [(SRC1, SRC2,
          pack(0xFFFE, 0x0001, 0, 0, 0x0123, 0x0001, 0x00FF, 0x0001)),
         (pack(*[0xFFFF] * 8), pack(*[0xFFFF] * 8), pack(*[0xFFFE] * 8)),
         (pack(*[0x8000] * 8), pack(*[0x8000] * 8), pack(*[0x4000] * 8)),
         (pack(*[0x0100] * 8), pack(*[0x0100] * 8), pack(*[0x0001] * 8)),
         (pack(*[0xFFFF] * 8), pack(*[1] * 8), 0)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, REG)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpmulhuw", ("x", 1), ("x", 3), 2, 6, 16))
                # EVEX.W ignored natively: W=1 decodes identically
                row = dec(mod, REG_W1)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmulhuw", ("x", 1), ("x", 3), 2))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc), (("x", 11), ("x", 9), 10))
                row = dec(mod, MEM)
                self.assertEqual(row.b, ("m", 1, None, 1, 0, False))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size), (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # b=1 reg or mem (no word broadcast) / z aaa=0 /
                # pp!=66 / m-mmmm!=0F / U=0 / reserved / legacy /
                # REX: native #UD.  aaa=1, z+aaa, L'L=01/10,
                # R'=0, V'=0, X=0 mod=3: native-valid, unmodelled.
                # VEX vpmulhuw / legacy pmulhuw: different insns.
                for raw in ([0x62, 0xF1, 0x6D, 0x18, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xE4, 0x09],
                            [0x62, 0xF1, 0x6D, 0x88, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x09, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x89, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x28, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x48, 0xE4, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x08, 0xE4, 0xC3],
                            [0x62, 0xF1, 0x6D, 0x00, 0xE4, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x08, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x08, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0xE4, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0xE4, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0xE4, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x69, 0x08, 0xE4, 0xCB],
                            [0x62, 0xF5, 0x6D, 0x08, 0xE4, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x08, 0xE4, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x08, 0xE4, 0xCB],
                            [0xC5, 0xE9, 0xE4, 0xCB],
                            [0x66, 0x0F, 0xE4, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for src1, src2, want in CASES:
                with self.subTest(mod=mod.__name__, src1=hex(src1)):
                    m = run(mod, REG, {1: (1 << 128) - 1, 2: src1, 3: src2})
                    self.assertEqual(m.xmm[1], want)
            with self.subTest(mod=mod.__name__, op="high-mem-alias"):
                m = run(mod, HIGH, {10: SRC1, 9: SRC2})
                self.assertEqual(m.xmm[11], CASES[0][2])
                m = run(mod, MEM, {2: SRC1}, {1: 0x1000}, {0x1000: SRC2})
                self.assertEqual(m.xmm[1], CASES[0][2])
                m = run(mod, MEM16, {2: SRC1}, {1: 0x1000},
                        {0x1000: SRC1, 0x1010: SRC2})
                self.assertEqual(m.xmm[1], CASES[0][2])
                # dest aliases src1 (xmm1,xmm1,xmm3) and src2
                m = run(mod, [0x62, 0xF1, 0x75, 0x08, 0xE4, 0xCB],
                        {1: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], CASES[0][2])
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0xE4, 0xC9],
                        {1: SRC2, 2: SRC1})
                self.assertEqual(m.xmm[1], CASES[0][2])


if __name__ == "__main__":
    unittest.main()
