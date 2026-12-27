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
    machine.k = [0xFF] * 8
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


# vptestmb/mw/md/mq k1, xmm2, xmm3
CASES = {"vptestmb": [0x62, 0xF2, 0x6D, 0x08, 0x26, 0xCB],
         "vptestmw": [0x62, 0xF2, 0xED, 0x08, 0x26, 0xCB],
         "vptestmd": [0x62, 0xF2, 0x6D, 0x08, 0x27, 0xCB],
         "vptestmq": [0x62, 0xF2, 0xED, 0x08, 0x27, 0xCB]}


def pack(bits, lanes):
    return sum(v << (bits * i) for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("k", 1), ("x", 3), 2))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x26, 0x48, 0x01])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4], row.cc),
                                 ("vptestmb", ("k", 1), "m", 16, 2))
                row = dec(mod, [0x62, 0xF2, 0x55, 0x08, 0x27, 0x50, 0xFE])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4], row.cc),
                                 ("vptestmd", ("k", 2), "m", -32, 5))
                # writemask, 256-bit, broadcast, zeroing,
                # wrong pp (F3), U=0, wrong mm, R cleared
                # (dest past k7), R' cleared, source past
                # xmm15 (EVEX.X cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x09, 0x26, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0x26, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x48, 0x26, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x26, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x26, 0xCB],
                            [0x62, 0xF2, 0x69, 0x08, 0x26, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x26, 0xCB],
                            [0x62, 0x72, 0x6D, 0x08, 0x26, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x26, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x26, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x28, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512BW/DQ/VL vectors; k preset to
            # 0xFF in run() proves upper bits zeroed
            # (byte form fills all 16 bits).
            with self.subTest(mod=mod.__name__, op="vptestmb"):
                m = run(mod, CASES["vptestmb"],
                        {2: pack(8, [1,0,0xFF,0x80,2,0,0x10,0,1,1,0,0x55,0xAA,0,3,0]),
                         3: pack(8, [1,5,0,0x7F,2,0,0x0F,1,0,1,0,0xAA,0x55,9,0,0])})
                self.assertEqual(m.k[1], 0x0211)
            with self.subTest(mod=mod.__name__, op="vptestmw"):
                m = run(mod, CASES["vptestmw"],
                        {2: pack(16, [1,0,0xFFFF,0x8000,2,0,0x1000,0]),
                         3: pack(16, [1,5,0,0x7FFF,2,0,0x0FFF,1])})
                self.assertEqual(m.k[1], 0x11)
            with self.subTest(mod=mod.__name__, op="vptestmd"):
                m = run(mod, CASES["vptestmd"],
                        {2: pack(32, [1, 0x80000000, 7, 0]),
                         3: pack(32, [1, 0x7FFFFFFF, 0, 5])})
                self.assertEqual(m.k[1], 0x1)
            with self.subTest(mod=mod.__name__, op="vptestmq"):
                m = run(mod, CASES["vptestmq"],
                        {2: pack(64, [0x8000000000000000, 0]),
                         3: pack(64, [0x7FFFFFFFFFFFFFFF, 9])})
                self.assertEqual(m.k[1], 0x0)
            with self.subTest(mod=mod.__name__, op="mem-b"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x26, 0x48, 0x01],
                        {2: pack(8, [1,0,0xFF,0x80,2,0,0x10,0,1,1,0,0x55,0xAA,0,3,0])},
                        {0: 0x1000},
                        {0x1010: pack(8, [1,5,0,0x7F,2,0,0x0F,1,0,1,0,0xAA,0x55,9,0,0])})
                self.assertEqual(m.k[1], 0x0211)
            with self.subTest(mod=mod.__name__, op="mem-d"):
                m = run(mod, [0x62, 0xF2, 0x55, 0x08, 0x27, 0x50, 0xFE],
                        {5: pack(32, [1, 0x80000000, 7, 0])},
                        {0: 0x1000},
                        {0x0FE0: pack(32, [1, 0x7FFFFFFF, 0, 5])})
                self.assertEqual(m.k[2], 0x1)
            with self.subTest(mod=mod.__name__, op="same-src"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x26, 0xCA],
                        {2: pack(8, [0,7,0,9] + [0]*12)})
                self.assertEqual(m.k[1], 0x000A)

if __name__ == "__main__":
    unittest.main()
