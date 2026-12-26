import pathlib
import struct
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
CASES = {'vpmovuswb': [0x62, 0xF2, 0x7E, 0x08, 0x10, 0xD1],
         'vpmovusdb': [0x62, 0xF2, 0x7E, 0x08, 0x11, 0xD1],
         'vpmovusqb': [0x62, 0xF2, 0x7E, 0x08, 0x12, 0xD1],
         'vpmovusdw': [0x62, 0xF2, 0x7E, 0x08, 0x13, 0xD1],
         'vpmovusqw': [0x62, 0xF2, 0x7E, 0x08, 0x14, 0xD1],
         'vpmovusqd': [0x62, 0xF2, 0x7E, 0x08, 0x15, 0xD1],
         'vpmovswb': [0x62, 0xF2, 0x7E, 0x08, 0x20, 0xD1],
         'vpmovsdb': [0x62, 0xF2, 0x7E, 0x08, 0x21, 0xD1],
         'vpmovsqb': [0x62, 0xF2, 0x7E, 0x08, 0x22, 0xD1],
         'vpmovsdw': [0x62, 0xF2, 0x7E, 0x08, 0x23, 0xD1],
         'vpmovsqw': [0x62, 0xF2, 0x7E, 0x08, 0x24, 0xD1],
         'vpmovsqd': [0x62, 0xF2, 0x7E, 0x08, 0x25, 0xD1]}

# Source lanes verified natively on AVX512F/BW/VL.
# Build each 128-bit source from its lane values.
def src128(fmt, vals):
    return int.from_bytes(struct.pack(fmt, *vals), "little")

SRC = {
    'wb': src128("<8h", (-1000, 255, 0, -1, 300, -129, 127, 1000)),
    'db': src128("<4i", (-1000, 200, -1, 100000)),
    'dw': src128("<4i", (-1000, 200, -1, 100000)),
    'qb': src128("<2q", (-1000, 5000000000)),
    'qw': src128("<2q", (-1000, 5000000000)),
    'qd': src128("<2q", (-1000, 5000000000)),
}
EXPECT = {
    'vpmovswb': bytes([0x80, 0x7F, 0x00, 0xFF, 0x7F, 0x80, 0x7F, 0x7F]),
    'vpmovuswb': bytes([0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0x7F, 0xFF]),
    'vpmovsdb': bytes([0x80, 0x7F, 0xFF, 0x7F]),
    'vpmovusdb': bytes([0xFF, 0xC8, 0xFF, 0xFF]),
    'vpmovsqb': bytes([0x80, 0x7F]),
    'vpmovusqb': bytes([0xFF, 0xFF]),
    'vpmovsdw': bytes.fromhex("18fcc800ffffff7f"),
    'vpmovusdw': bytes.fromhex("ffffc800ffffffff"),
    'vpmovsqw': bytes.fromhex("18fcff7f"),
    'vpmovusqw': bytes.fromhex("ffffffff"),
    'vpmovsqd': bytes.fromhex("18fcffffffffff7f"),
    'vpmovusqd': bytes.fromhex("ffffffffffffffff"),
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
                row = dec(mod, [0x62, 0x52, 0x7E, 0x08, 0x21, 0xD1])
                self.assertEqual((row.a, row.b), (("x", 9), ("x", 10)))
                row = dec(mod, [0x62, 0xF2, 0x7E, 0x08, 0x21, 0x10])
                self.assertEqual((row.a[0], row.b), ("m", ("x", 2)))
                # EVEX disp8 scaled by the stored size.
                row = dec(mod, [0x62, 0xF2, 0x7E, 0x08, 0x21, 0x50, 0x02])
                self.assertEqual(row.a[4], 8)
                row = dec(mod, [0x62, 0xF2, 0x7E, 0x08, 0x22, 0x50, 0x01])
                self.assertEqual(row.a[4], 2)
                row = dec(mod, [0x62, 0xF2, 0x7E, 0x08, 0x20, 0x50, 0x01])
                self.assertEqual(row.a[4], 8)
                row = dec(mod, [0x62, 0xF2, 0x7E, 0x08, 0x14, 0x50, 0x01])
                self.assertEqual(row.a[4], 4)
                row = dec(mod, [0x62, 0xF2, 0x7E, 0x08, 0x15, 0x50, 0x01])
                self.assertEqual(row.a[4], 8)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, raw in CASES.items():
                    source = SRC[op[-2:]]
                    m = run(mod, raw, {1: (1 << 128) - 1, 2: source})
                    self.assertEqual(
                        m.xmm[1],
                        int.from_bytes(EXPECT[op], "little"), op)
                    self.assertEqual(m.xmm[2], source)
                # Memory store writes only the packed bytes.
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x21, 0x10],
                        {2: SRC['db']}, {0: 0x1000},
                        {0x1000: (1 << 128) - 1})
                self.assertEqual(m.memory.bytes_at(0x1000, 8),
                                 EXPECT['vpmovsdb'] + b"\xff" * 4)
                # Scaled disp8 store: vpmovsqb to [rax+2].
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x22, 0x50, 0x01],
                        {2: SRC['qb']}, {0: 0x1000},
                        {0x1000: (1 << 128) - 1})
                self.assertEqual(m.memory.bytes_at(0x1000, 6),
                                 b"\xff\xff" + EXPECT['vpmovsqb']
                                 + b"\xff\xff")
                # vpmovusqd store of 8 bytes to [rax+8].
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x15, 0x50, 0x01],
                        {2: SRC['qd']}, {0: 0x1000},
                        {0x1000: (1 << 128) - 1})
                self.assertEqual(m.memory.bytes_at(0x1008, 8),
                                 EXPECT['vpmovusqd'])
                # Extended registers.
                m = run(mod, [0x62, 0x52, 0x7E, 0x08, 0x21, 0xD1],
                        {9: (1 << 128) - 1, 10: SRC['db']})
                self.assertEqual(
                    m.xmm[9],
                    int.from_bytes(EXPECT['vpmovsdb'], "little"))

if __name__ == "__main__":
    unittest.main()
