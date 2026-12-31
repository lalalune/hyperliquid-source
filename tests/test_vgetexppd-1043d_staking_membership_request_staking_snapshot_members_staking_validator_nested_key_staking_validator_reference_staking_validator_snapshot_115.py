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


BASE = [0x62, 0xF2, 0xFD, 0x08, 0x42, 0xCB]  # xmm1, xmm3
HIGH = [0x62, 0x52, 0xFD, 0x08, 0x42, 0xCB]  # xmm9, xmm11
MEM = [0x62, 0xF2, 0xFD, 0x08, 0x42, 0x08]  # xmm1, [rax]
MEM16 = [0x62, 0xF2, 0xFD, 0x08, 0x42, 0x48, 0x01]  # [rax+16]
SIB = [0x62, 0xB2, 0xFD, 0x08, 0x42, 0x0C, 0x01]  # [rcx+r8]
ALIAS = [0x62, 0xF2, 0xFD, 0x08, 0x42, 0xC9]  # xmm1, xmm1


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= struct.unpack("<Q", struct.pack("<d", value))[0] << (64 * lane)
    return result


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vgetexppd", ("x", 1), ("x", 3), None, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 9), ("x", 11)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("m", 0, None, 1, 0, False)))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # writemask, z, EVEX.b, L'L != 00, V'=0,
                # pp none/F3/F2, W=0, vvvv != 1111,
                # m-mmmm 00/0F/0F3A, opcode 43,
                # dest/src xmm17, legacy prefix/REX
                for raw in ([0x62, 0xF2, 0xFD, 0x09, 0x42, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x89, 0x42, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x88, 0x42, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x18, 0x42, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x28, 0x42, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x48, 0x42, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x68, 0x42, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x00, 0x42, 0xCB],
                            [0x62, 0xF2, 0xFC, 0x08, 0x42, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x08, 0x42, 0xCB],
                            [0x62, 0xF2, 0xFF, 0x08, 0x42, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x08, 0x42, 0xCB],
                            [0x62, 0xF2, 0xF5, 0x08, 0x42, 0xCB],
                            [0x62, 0xF2, 0x81, 0x08, 0x42, 0xCB],
                            [0x62, 0xF0, 0xFD, 0x08, 0x42, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x08, 0x42, 0xCB],
                            [0x62, 0xF3, 0xFD, 0x08, 0x42, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x08, 0x43, 0xCB],
                            [0x62, 0xE2, 0xFD, 0x08, 0x42, 0xCB],
                            [0x62, 0xB2, 0xFD, 0x08, 0x42, 0xC9],
                            [0x66, 0x62, 0xF2, 0xFD, 0x08, 0x42, 0xCB],
                            [0x48, 0x62, 0xF2, 0xFD, 0x08, 0x42, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                cases = [([8.0, -8.0], [3.0, 3.0]),
                         ([1.0, 0.5], [0.0, -1.0]),
                         ([3.0, 7.9], [1.0, 2.0]),
                         ([0.75, 1.5], [-1.0, 0.0])]
                for src, want in cases:
                    m = run(mod, BASE, {3: pack(src), 1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], pack(want), src)
                # signed zero -> -inf, signed inf -> +inf
                m = run(mod, BASE, {3: pack_bits([0, 0x8000000000000000])})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xFFF0000000000000, 0xFFF0000000000000]))
                m = run(mod, BASE, {3: pack_bits(
                    [0x7FF0000000000000, 0xFFF0000000000000])})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FF0000000000000, 0x7FF0000000000000]))
                # denormals, smallest normal, largest finite
                m = run(mod, BASE, {3: pack_bits([1, 2])})
                self.assertEqual(m.xmm[1], pack([-1074.0, -1073.0]))
                m = run(mod, BASE, {3: pack_bits(
                    [0x0008000000000000, 0x0010000000000000])})
                self.assertEqual(m.xmm[1], pack([-1023.0, -1022.0]))
                m = run(mod, BASE, {3: pack_bits(
                    [0x000FFFFFFFFFFFFF, 0x0004000000000000])})
                self.assertEqual(m.xmm[1], pack([-1023.0, -1024.0]))
                m = run(mod, BASE, {3: pack_bits(
                    [0x7FEFFFFFFFFFFFFF, 0x8000000000000001])})
                self.assertEqual(m.xmm[1], pack([1023.0, -1074.0]))
                # QNaN unchanged, SNaN quieted, sign kept
                m = run(mod, BASE, {3: pack_bits(
                    [0x7FF8000000000001, 0x7FF0000000000001])})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FF8000000000001, 0x7FF8000000000001]))
                m = run(mod, BASE, {3: pack_bits(
                    [0xFFF8000000000002, 0xFFF0000000000002])})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xFFF8000000000002, 0xFFF8000000000002]))
                m = run(mod, HIGH, {11: pack([8.0, -8.0])})
                self.assertEqual(m.xmm[9], pack([3.0, 3.0]))
                m = run(mod, MEM, {}, {0: 0x1000},
                        {0x1000: pack([8.0, 0.5])})
                self.assertEqual(m.xmm[1], pack([3.0, -1.0]))
                m = run(mod, MEM16, {}, {0: 0x1000},
                        {0x1000: pack([9.5, 9.5]),
                         0x1010: pack([1.0, 2.0])})
                self.assertEqual(m.xmm[1], pack([0.0, 1.0]))
                m = run(mod, ALIAS, {1: pack([8.0, -8.0])})
                self.assertEqual(m.xmm[1], pack([3.0, 3.0]))


if __name__ == "__main__":
    unittest.main()
