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


CASES = {"vpmovsqb": ([0x62, 0xF2, 0x7E, 0x08, 0x22, 0xD1], 2),
         "vpmovsqw": ([0x62, 0xF2, 0x7E, 0x08, 0x24, 0xD1], 4),
         "vpmovsqd": ([0x62, 0xF2, 0x7E, 0x08, 0x25, 0xD1], 8)}


def pack64(lanes):
    return sum((v & ((1 << 64) - 1)) << (64 * i) for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, (raw, width) in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.width),
                                     (("x", 1), ("x", 2), width))
            with self.subTest(mod=mod.__name__, op="mem-dest"):
                for opcode, disp in ((0x22, 2), (0x24, 4), (0x25, 8)):
                    row = dec(mod, [0x62, 0xF2, 0x7E, 0x08, opcode, 0x50, 0x01])
                    self.assertEqual((row.a[0], row.a[4], row.b),
                                     ("m", disp, ("x", 2)))
                for raw in ([0x62, 0xF2, 0x7E, 0x09, 0x25, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x28, 0x25, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x25, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x25, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x00, 0x25, 0xD1],
                            [0x62, 0xF2, 0xFE, 0x08, 0x25, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x25, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x08, 0x25, 0xD1],
                            [0x62, 0xF2, 0x76, 0x08, 0x25, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x25, 0xD1],
                            [0x62, 0xE2, 0x7E, 0x08, 0x25, 0xD1],
                            [0x62, 0xB2, 0x7E, 0x08, 0x25, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        full = (1 << 128) - 1
        vectors = {"vpmovsqd": ([5000000000, -5000000000],
                                0x800000007FFFFFFF),
                   "vpmovsqw": ([100000, -100000], 0x80007FFF),
                   "vpmovsqb": ([1000, -1000], 0x807F)}
        for mod in MODS:
            for op, (src, expected) in vectors.items():
                with self.subTest(mod=mod.__name__, op=op):
                    m = run(mod, CASES[op][0],
                            {1: full, 2: pack64(src)})
                    self.assertEqual(m.xmm[1], expected)
            with self.subTest(mod=mod.__name__, op="in-range"):
                m = run(mod, CASES["vpmovsqb"][0],
                        {1: full, 2: pack64([127, -128])})
                self.assertEqual(m.xmm[1], 0x807F)
                m = run(mod, CASES["vpmovsqd"][0],
                        {1: full, 2: pack64([-1, 42])})
                self.assertEqual(m.xmm[1], 42 << 32 | 0xFFFFFFFF)
            with self.subTest(mod=mod.__name__, op="mem-dest"):
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x24, 0x50, 0x01],
                        {2: pack64([100000, -100000])},
                        {0: 0x1000},
                        {0x1000: int.from_bytes(b"\xaa" * 16, "little")})
                self.assertEqual(m.memory.bytes_at(0x1000, 12),
                                 b"\xaa" * 4 + b"\xff\x7f\x00\x80" + b"\xaa" * 4)
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x22, 0xD2],
                        {2: pack64([1000, -1000])})
                self.assertEqual(m.xmm[2], 0x807F)


if __name__ == "__main__":
    unittest.main()
