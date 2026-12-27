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


# dest xmm1, source xmm2 for every form
CASES = {"vpmovswb": [0x62, 0xF2, 0x7E, 0x08, 0x20, 0xD1],
         "vpmovsdb": [0x62, 0xF2, 0x7E, 0x08, 0x21, 0xD1],
         "vpmovsqb": [0x62, 0xF2, 0x7E, 0x08, 0x22, 0xD1],
         "vpmovsdw": [0x62, 0xF2, 0x7E, 0x08, 0x23, 0xD1],
         "vpmovsqw": [0x62, 0xF2, 0x7E, 0x08, 0x24, 0xD1],
         "vpmovsqd": [0x62, 0xF2, 0x7E, 0x08, 0x25, 0xD1]}
def pack(vals, bits):
    return sum((v & ((1 << bits) - 1)) << (bits*i)
               for i, v in enumerate(vals))
WORDS = pack([1000,-1000,127,-128,128,-129,0,42], 16)
DWORDS_B = pack([100000,-100000,127,-129], 32)
DWORDS_W = pack([100000,-100000,32767,-32769], 32)
QWORDS_BW = pack([10000000000,-10000000000], 64)
QWORDS_D = pack([5000000000,-5000000000], 64)
EXPECT = {"vpmovswb": (WORDS, 0x2A00807F807F807F),
          "vpmovsdb": (DWORDS_B, 0x807F807F),
          "vpmovsqb": (QWORDS_BW, 0x807F),
          "vpmovsdw": (DWORDS_W, 0x80007FFF80007FFF),
          "vpmovsqw": (QWORDS_BW, 0x80007FFF),
          "vpmovsqd": (QWORDS_D, 0x800000007FFFFFFF)}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b),
                                     (("x", 1), ("x", 2)))
            with self.subTest(mod=mod.__name__):
                # mem dest [rax+16]: disp8 scaled by dest size
                for opcode, disp8 in ((0x20,2),(0x21,4),(0x22,8),
                                      (0x23,2),(0x24,4),(0x25,2)):
                    row = dec(mod, [0x62,0xF2,0x7E,0x08,opcode,0x50,disp8])
                    self.assertEqual((row.a[0], row.a[4]), ("m", 16))
                    self.assertEqual(row.b, ("x", 2))
                for raw in ([0x62,0xF2,0x7E,0x09,0x20,0xD1],
                            [0x62,0xF2,0x7E,0x28,0x20,0xD1],
                            [0x62,0xF2,0x7E,0x18,0x20,0xD1],
                            [0x62,0xF2,0xFE,0x08,0x20,0xD1],
                            [0x62,0xF2,0x6E,0x08,0x20,0xD1],
                            [0x62,0xF3,0x7E,0x08,0x20,0xD1],
                            [0x62,0xF2,0x7D,0x08,0x20,0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for op, raw in CASES.items():
                src, expect = EXPECT[op]
                with self.subTest(mod=mod.__name__, op=op):
                    m = run(mod, raw, {1: (1 << 128) - 1, 2: src})
                    self.assertEqual(m.xmm[1], expect)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62,0xF2,0x7E,0x08,0x22,0x50,0x08],
                        {2: QWORDS_BW}, {0: 0x1000},
                        {0x1010: (1 << 128) - 1})
                self.assertEqual(m.memory.read(0x1010, 8),
                                 0xFFFFFFFFFFFF807F)
                m = run(mod, [0x62,0xF2,0x7E,0x08,0x20,0x50,0x02],
                        {2: WORDS}, {0: 0x1000},
                        {0x1010: (1 << 128) - 1})
                self.assertEqual(m.memory.read(0x1010, 16),
                                 ((1 << 64) - 1) << 64 | 0x2A00807F807F807F)


if __name__ == "__main__":
    unittest.main()
