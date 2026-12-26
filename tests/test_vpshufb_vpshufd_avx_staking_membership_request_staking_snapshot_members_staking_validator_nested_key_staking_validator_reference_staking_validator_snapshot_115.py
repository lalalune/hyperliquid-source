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


def run(mod, raw, xmm, regs=None):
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
    machine.step(dec(mod, raw))
    return machine


CASES = {'vpshufb': [196, 226, 113, 0, 194], 'vpshufhw': [197, 250, 112, 194, 27], 'vpshuflw': [197, 251, 112, 194, 27], 'vpshufd': [197, 249, 112, 194, 27]}


def lanes(value, bits):
    return [(value >> (bits * i)) & ((1 << bits) - 1)
            for i in range(128 // bits)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                def pack(vals, bits):
                    return sum((v & ((1 << bits) - 1)) << (bits * i)
                               for i, v in enumerate(vals))
                # vpshufb: reverse via index, high-bit index zeroes
                src = list(range(0x10, 0x20))
                idx = [15, 14, 13, 12, 11, 10, 9, 8,
                       7, 6, 5, 4, 3, 2, 1, 0x80]
                m = run(mod, CASES["vpshufb"],
                        {1: pack(src, 8), 2: pack(idx, 8)})
                self.assertEqual(
                    lanes(m.xmm[0], 8),
                    [0x1F, 0x1E, 0x1D, 0x1C, 0x1B, 0x1A, 0x19, 0x18,
                     0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, 0])
                # imm8 0x1B reverses the selected lanes
                words = [0x1000 + i for i in range(8)]
                m = run(mod, CASES["vpshufhw"], {2: pack(words, 16)})
                self.assertEqual(lanes(m.xmm[0], 16),
                                 words[:4] + words[7:3:-1])
                m = run(mod, CASES["vpshuflw"], {2: pack(words, 16)})
                self.assertEqual(lanes(m.xmm[0], 16),
                                 words[3::-1] + words[4:])
                dwords = [0x10000000 + i for i in range(4)]
                m = run(mod, CASES["vpshufd"], {2: pack(dwords, 32)})
                self.assertEqual(lanes(m.xmm[0], 32), dwords[::-1])
                # three-byte VEX form decodes the same
                row = dec(mod, [0xC4, 0xE1, 0x7A, 0x70, 0xC2, 0x1B])
                self.assertEqual((row.op, row.target),
                                 ("vpshufhw", 0x1B))
                row = dec(mod, CASES["vpshufb"])
                self.assertEqual((row.op, row.cc), ("vpshufb", 1))
                # memory index source: zeroed memory picks byte 0
                m = run(mod, [0xC4, 0xE2, 0x71, 0x00, 0x02],
                        {1: pack(src, 8)}, regs={2: 0x1000})
                self.assertEqual(lanes(m.xmm[0], 8), [0x10] * 16)
                # memory source for vpshufd: zeroed memory gives 0
                m = run(mod, [0xC5, 0xF9, 0x70, 0x02, 0x1B],
                        {}, regs={2: 0x1000})
                self.assertEqual(m.xmm[0], 0)

if __name__ == "__main__":
    unittest.main()
