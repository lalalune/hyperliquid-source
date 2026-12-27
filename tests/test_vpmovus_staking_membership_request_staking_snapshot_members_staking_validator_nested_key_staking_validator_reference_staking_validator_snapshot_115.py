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
CASES = {"vpmovuswb": [0x62, 0xF2, 0x7E, 0x08, 0x10, 0xD1],
         "vpmovusdb": [0x62, 0xF2, 0x7E, 0x08, 0x11, 0xD1],
         "vpmovusqb": [0x62, 0xF2, 0x7E, 0x08, 0x12, 0xD1],
         "vpmovusdw": [0x62, 0xF2, 0x7E, 0x08, 0x13, 0xD1],
         "vpmovusqw": [0x62, 0xF2, 0x7E, 0x08, 0x14, 0xD1],
         "vpmovusqd": [0x62, 0xF2, 0x7E, 0x08, 0x15, 0xD1]}
WORDS = sum(v << (16*i) for i, v in enumerate(
    [0,1,127,255,256,1000,32767,65535]))
DWORDS = sum(v << (32*i) for i, v in enumerate(
    [0,255,32768,70000]))
QWORDS = 1 | (5000000000 << 64)
EXPECT = {"vpmovuswb": (WORDS, 0xFFFFFFFFFF7F0100),
          "vpmovusdb": (DWORDS, 0xFFFFFF00),
          "vpmovusqb": (QWORDS, 0xFF01),
          "vpmovusdw": (DWORDS, 0xFFFF800000FF0000),
          "vpmovusqw": (QWORDS, 0xFFFF0001),
          "vpmovusqd": (QWORDS, 0xFFFFFFFF00000001)}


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
                for opcode, disp8 in ((0x10,2),(0x11,4),(0x12,8),
                                      (0x13,2),(0x14,4),(0x15,2)):
                    row = dec(mod, [0x62,0xF2,0x7E,0x08,opcode,0x50,disp8])
                    self.assertEqual((row.a[0], row.a[4]), ("m", 16))
                    self.assertEqual(row.b, ("x", 2))
                for raw in ([0x62,0xF2,0x7E,0x09,0x10,0xD1],
                            [0x62,0xF2,0x7E,0x28,0x10,0xD1],
                            [0x62,0xF2,0x7E,0x18,0x10,0xD1],
                            [0x62,0xF2,0xFE,0x08,0x10,0xD1],
                            [0x62,0xF2,0x6E,0x08,0x10,0xD1],
                            [0x62,0xF3,0x7E,0x08,0x10,0xD1],
                            [0x62,0xF2,0x7D,0x08,0x10,0xD1]):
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
                m = run(mod, [0x62,0xF2,0x7E,0x08,0x12,0x50,0x08],
                        {2: QWORDS}, {0: 0x1000},
                        {0x1010: (1 << 128) - 1})
                self.assertEqual(m.memory.read(0x1010, 8),
                                 0xFFFFFFFFFFFFFF01)
                m = run(mod, [0x62,0xF2,0x7E,0x08,0x10,0x50,0x02],
                        {2: WORDS}, {0: 0x1000},
                        {0x1010: (1 << 128) - 1})
                self.assertEqual(m.memory.read(0x1010, 16),
                                 ((1 << 64) - 1) << 64 | 0xFFFFFFFFFF7F0100)


if __name__ == "__main__":
    unittest.main()
