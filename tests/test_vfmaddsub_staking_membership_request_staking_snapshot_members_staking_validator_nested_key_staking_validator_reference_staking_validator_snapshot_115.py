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


# dest xmm1, SRC1 xmm2 (vvvv), SRC2 xmm3 (is4), addend xmm4 (r/m), W=1
CASES = {'vfmaddsubps': [0xC4, 0xE3, 0xE9, 0x5C, 0xCC, 0x30],
         'vfmaddsubpd': [0xC4, 0xE3, 0xE9, 0x5D, 0xCC, 0x30],
         'vfmsubaddps': [0xC4, 0xE3, 0xE9, 0x5E, 0xCC, 0x30],
         'vfmsubaddpd': [0xC4, 0xE3, 0xE9, 0x5F, 0xCC, 0x30]}


def pack_ps(lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= struct.unpack("<I", struct.pack("<f", lane))[0] << (32 * i)
    return value


def pack_pd(lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= struct.unpack("<Q", struct.pack("<d", lane))[0] << (64 * i)
    return value


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 4))
                    self.assertEqual(row.cc, 2)
                    self.assertEqual(row.target, 3 | 16)
                    self.assertEqual(row.size, 6)
                    # is4 low nibble must be zero
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw[:-1] + [0x31])
                    # L=1 is not this 128-bit form
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, [0xC4, 0xE3, 0xED, raw[3], 0xCC, 0x30])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # extended dest xmm9, is4 xmm10
                row = dec(mod, [0xC4, 0x63, 0xE9, 0x5C, 0xCC, 0xA0])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.target, 10 | 16)
                # W=0 memory SRC2: r/m is memory, is4 is addend
                row = dec(mod, [0xC4, 0xE3, 0x69, 0x5C, 0x08, 0x40])
                self.assertEqual(row.target, 4)
                self.assertEqual(row.b[0], "m")

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                xmm = {2: pack_ps([2.0, 3.0, 4.0, 5.0]),
                       3: pack_ps([10.0, 10.0, 10.0, 10.0]),
                       4: pack_ps([1.0, 1.0, 1.0, 1.0])}
                m = run(mod, CASES["vfmaddsubps"], xmm)
                self.assertEqual(m.xmm[1],
                                 pack_ps([19.0, 31.0, 39.0, 51.0]))
                m = run(mod, CASES["vfmsubaddps"], xmm)
                self.assertEqual(m.xmm[1],
                                 pack_ps([21.0, 29.0, 41.0, 49.0]))
                xmm = {2: pack_pd([2.0, 3.0]),
                       3: pack_pd([10.0, 10.0]),
                       4: pack_pd([1.0, 1.0])}
                m = run(mod, CASES["vfmaddsubpd"], xmm)
                self.assertEqual(m.xmm[1], pack_pd([19.0, 31.0]))
                m = run(mod, CASES["vfmsubaddpd"], xmm)
                self.assertEqual(m.xmm[1], pack_pd([21.0, 29.0]))
                # W=1 memory addend: is4 xmm3 is SRC2, [rax] addend
                m = run(mod, [0xC4, 0xE3, 0xE9, 0x5C, 0x08, 0x30],
                        {2: pack_ps([2.0, 3.0, 4.0, 5.0]),
                         3: pack_ps([10.0, 10.0, 10.0, 10.0])},
                        {0: 0x1000},
                        {0x1000: pack_ps([1.0, 1.0, 1.0, 1.0])})
                self.assertEqual(m.xmm[1],
                                 pack_ps([19.0, 31.0, 39.0, 51.0]))
                # W=0 memory SRC2: [rax] is SRC2, is4 xmm4 addend
                m = run(mod, [0xC4, 0xE3, 0x69, 0x5C, 0x08, 0x40],
                        {2: pack_ps([2.0, 3.0, 4.0, 5.0]),
                         4: pack_ps([1.0, 1.0, 1.0, 1.0])},
                        {0: 0x1000},
                        {0x1000: pack_ps([10.0, 10.0, 10.0, 10.0])})
                self.assertEqual(m.xmm[1],
                                 pack_ps([19.0, 31.0, 39.0, 51.0]))

if __name__ == "__main__":
    unittest.main()
