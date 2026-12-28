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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0xFF] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine



# vcvtps2dq xmm1{k2}, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0x7D, 0x8A if z else 0x0A, 0x5B, 0xCB]


HIGH = [0x62, 0x51, 0x7D, 0x0F, 0x5B, 0xCB]  # xmm9{k7}, xmm11
MEM = [0x62, 0xF1, 0x7D, 0x0A, 0x5B, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF1, 0x7D, 0x8A, 0x5B, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB1, 0x7D, 0x0B, 0x5B, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF1, 0x7D, 0x0A, 0x5B, 0xC9]  # xmm1{k2}, xmm1


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcvtps2dq", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 1 << 3)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 | 1 << 3, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3))
                # unmasked, z without mask, EVEX.b, L'L, V'=0,
                # pp none/F3/F2, W=1, vvvv!=1111, m-mmmm
                # 00/0F38/0F3A, opcode 5C, dest/src above
                # xmm15, legacy prefix/REX
                for raw in ([0x62, 0xF1, 0x7D, 0x08, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x88, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x1A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x2A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x4A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x6A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x02, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x75, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x5C, 0xCB],
                            [0x62, 0xE1, 0x7D, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xB1, 0x7D, 0x0A, 0x5B, 0xCB],
                            [0x66, 0x62, 0xF1, 0x7D, 0x0A, 0x5B, 0xCB],
                            [0x48, 0x62, 0xF1, 0x7D, 0x0A, 0x5B, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors (float32 bit patterns -> int32)
        old = pack_bits([0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD])
        cases = [
            # 1.5, 2.5, -1.5, 0.5 (round-to-nearest-even)
            ([0x3FC00000, 0x40200000, 0xBFC00000, 0x3F000000],
             [2, 2, 0xFFFFFFFE, 0]),
            # 3.5, -0.5, -2.5, 4.5
            ([0x40600000, 0xBF000000, 0xC0200000, 0x40900000],
             [4, 0, 0xFFFFFFFE, 4]),
            # qNaN, sNaN, +inf, -inf -> indefinite
            ([0x7FC00000, 0x7F800001, 0x7F800000, 0xFF800000],
             [0x80000000] * 4),
            # 2^31, -2^31, 1e10, -0.0
            ([0x4F000000, 0xCF000000, 0x501502F9, 0x80000000],
             [0x80000000, 0x80000000, 0x80000000, 0]),
            # largest float below 2^31 and its negation,
            # just below 0.5, -1.0
            ([0x4EFFFFFF, 0xCEFFFFFF, 0x3EFFFFFF, 0xBF800000],
             [0x7FFFFF80, 0x80000080, 0, 0xFFFFFFFF]),
        ]
        src_a = pack_bits(cases[0][0])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for src, want in cases:
                    m = run(mod, base(), {1: old, 3: pack_bits(src)},
                            k={2: 0xF})
                    self.assertEqual(m.xmm[1], pack_bits(want), src)
                # Per-lane merging / zeroing (native)
                m = run(mod, base(), {1: old, 3: src_a}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [2, 0xBBBBBBBB, 0xFFFFFFFE, 0xDDDDDDDD]))
                m = run(mod, base(z=1), {1: old, 3: src_a}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [2, 0, 0xFFFFFFFE, 0]))
                m = run(mod, base(), {1: old, 3: src_a}, k={2: 0})
                self.assertEqual(m.xmm[1], old)
                m = run(mod, base(z=1), {1: old, 3: src_a}, k={2: 0xF0})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(), {1: old, 3: src_a}, k={2: 0xA})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xAAAAAAAA, 2, 0xCCCCCCCC, 0]))
                m = run(mod, HIGH, {9: old, 11: src_a}, k={7: 0xF})
                self.assertEqual(m.xmm[9], pack_bits(cases[0][1]))
                m = run(mod, MEM, {1: old}, {0: 0x1000},
                        {0x1000: src_a}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(cases[0][1]))
                m = run(mod, MEM16, {1: old}, {0: 0x1000},
                        {0x1000: old, 0x1010: src_a}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(cases[0][1]))
                m = run(mod, SIB, {1: old}, {1: 0x1000, 8: 0x10},
                        {0x1010: src_a}, k={3: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(cases[0][1]))
                # Destination aliasing source (native)
                m = run(mod, ALIAS, {1: src_a}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [2, 0x40200000, 0xFFFFFFFE, 0x3F000000]))


if __name__ == "__main__":
    unittest.main()
