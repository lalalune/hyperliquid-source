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


# dest xmm1 (r/m), source xmm2 (reg field)
CASES = {'vpmovwb': [0x62, 0xF2, 0x7E, 0x08, 0x30, 0xD1],
         'vpmovdb': [0x62, 0xF2, 0x7E, 0x08, 0x31, 0xD1],
         'vpmovqb': [0x62, 0xF2, 0x7E, 0x08, 0x32, 0xD1],
         'vpmovdw': [0x62, 0xF2, 0x7E, 0x08, 0x33, 0xD1],
         'vpmovqw': [0x62, 0xF2, 0x7E, 0x08, 0x34, 0xD1],
         'vpmovqd': [0x62, 0xF2, 0x7E, 0x08, 0x35, 0xD1]}

SRC = int.from_bytes(bytes(range(16)), "little")
EXPECT = {
    'vpmovwb': bytes([0, 2, 4, 6, 8, 10, 12, 14]),
    'vpmovdb': bytes([0, 4, 8, 12]),
    'vpmovqb': bytes([0, 8]),
    'vpmovdw': bytes([0, 1, 4, 5, 8, 9, 12, 13]),
    'vpmovqw': bytes([0, 1, 8, 9]),
    'vpmovqd': bytes([0, 1, 2, 3, 8, 9, 10, 11]),
}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 2))
                    self.assertEqual(row.size, 6)
                    for bad in ([0x62, 0xF2, 0x7E, 0x28, raw[4], 0xD1],
                                [0x62, 0xF2, 0x7E, 0x09, raw[4], 0xD1],
                                [0x62, 0xF2, 0x7E, 0x88, raw[4], 0xD1],
                                [0x62, 0xF2, 0x7E, 0x18, raw[4], 0xD1],
                                [0x62, 0xF2, 0x7E, 0x00, raw[4], 0xD1],
                                [0x62, 0xF2, 0x7D, 0x08, raw[4], 0xD1],
                                [0x62, 0xF2, 0xFE, 0x08, raw[4], 0xD1],
                                [0x62, 0xF2, 0x76, 0x08, raw[4], 0xD1],
                                [0x62, 0xF3, 0x7E, 0x08, raw[4], 0xD1],
                                [0x62, 0xE2, 0x7E, 0x08, raw[4], 0xD1],
                                [0x62, 0xB2, 0x7E, 0x08, raw[4], 0xD1]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0x52, 0x7E, 0x08, 0x31, 0xD1])
                self.assertEqual((row.a, row.b), (("x", 9), ("x", 10)))
                row = dec(mod, [0x62, 0xF2, 0x7E, 0x08, 0x31, 0x10])
                self.assertEqual((row.a[0], row.b), ("m", ("x", 2)))
                # EVEX disp8 scaled by the stored size.
                row = dec(mod, [0x62, 0xF2, 0x7E, 0x08, 0x31, 0x50, 0x02])
                self.assertEqual(row.a[4], 8)
                row = dec(mod, [0x62, 0xF2, 0x7E, 0x08, 0x32, 0x50, 0x01])
                self.assertEqual(row.a[4], 2)
                row = dec(mod, [0x62, 0xF2, 0x7E, 0x08, 0x30, 0x50, 0x01])
                self.assertEqual(row.a[4], 8)
                row = dec(mod, [0x62, 0xF2, 0x7E, 0x08, 0x34, 0x50, 0x01])
                self.assertEqual(row.a[4], 4)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, raw in CASES.items():
                    # Dest preset all-ones: upper bits zeroed.
                    m = run(mod, raw, {1: (1 << 128) - 1, 2: SRC})
                    self.assertEqual(
                        m.xmm[1],
                        int.from_bytes(EXPECT[op], "little"), op)
                    self.assertEqual(m.xmm[2], SRC)
                # Memory store writes only the packed bytes.
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x31, 0x10],
                        {2: SRC}, {0: 0x1000},
                        {0x1000: (1 << 128) - 1})
                self.assertEqual(m.memory.bytes_at(0x1000, 8),
                                 EXPECT['vpmovdb'] + b"\xff" * 4)
                # Scaled disp8 store: vpmovqb to [rax+2].
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x32, 0x50, 0x01],
                        {2: SRC}, {0: 0x1000},
                        {0x1000: (1 << 128) - 1})
                self.assertEqual(m.memory.bytes_at(0x1000, 6),
                                 b"\xff\xff" + EXPECT['vpmovqb']
                                 + b"\xff\xff")
                # vpmovqd store of 8 bytes to [rax+8].
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x35, 0x50, 0x01],
                        {2: SRC}, {0: 0x1000},
                        {0x1000: (1 << 128) - 1})
                self.assertEqual(m.memory.bytes_at(0x1008, 8),
                                 EXPECT['vpmovqd'])
                # Extended registers.
                m = run(mod, [0x62, 0x52, 0x7E, 0x08, 0x31, 0xD1],
                        {9: (1 << 128) - 1, 10: SRC})
                self.assertEqual(
                    m.xmm[9],
                    int.from_bytes(EXPECT['vpmovdb'], "little"))

if __name__ == "__main__":
    unittest.main()
