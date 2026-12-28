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


# vpblendmq xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0xED, 0x8A if z else 0x0A, 0x64, 0xCB]


HIGH = [0x62, 0x52, 0xAD, 0x0F, 0x64, 0xCB]  # xmm9{k7}, xmm10, xmm11
MEM = [0x62, 0xF2, 0xED, 0x0A, 0x64, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0xED, 0x8A, 0x64, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB2, 0xED, 0x0B, 0x64, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS1 = [0x62, 0xF2, 0xF5, 0x0A, 0x64, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS1_Z = [0x62, 0xF2, 0xF5, 0x8A, 0x64, 0xCB]
ALIAS2 = [0x62, 0xF2, 0xED, 0x0A, 0x64, 0xDB]  # xmm3{k2}, xmm2, xmm3
ALIAS2_Z = [0x62, 0xF2, 0xED, 0x8A, 0x64, 0xDB]


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpblendmq", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 | 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                # unmasked, z without mask, EVEX.b, L'L, V'=0,
                # pp none/F3/F2, W=0 vpblendmd, m-mmmm
                # 00/0F/0F3A, other opcodes, dest/src2
                # xmm17/19, legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0xED, 0x08, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x2A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x4A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x6A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x02, 0x64, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x65, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x66, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0A, 0x64, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0A, 0x64, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x0A, 0x64, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x0A, 0x64, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: distinct qword bit
        # patterns per lane, old dest distinct and
        # never kept (blend selector is the mask)
        src1 = pack_bits([0x3FF0000000000000, 0x7FF8000000000001])
        src2 = pack_bits([0x4000000000000000, 0xFFF8000000000002])
        old = pack_bits([0x1111111111111111, 0x2222222222222222])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0, [0x3FF0000000000000, 0x7FF8000000000001]),
                        (base(z=1), 0, [0, 0]),
                        (base(), 1, [0x4000000000000000, 0x7FF8000000000001]),
                        (base(z=1), 1, [0x4000000000000000, 0]),
                        (base(), 2, [0x3FF0000000000000, 0xFFF8000000000002]),
                        (base(z=1), 2, [0, 0xFFF8000000000002]),
                        (base(), 3, [0x4000000000000000, 0xFFF8000000000002]),
                        (base(z=1), 3, [0x4000000000000000, 0xFFF8000000000002]),
                        # mask bits above lane 1 ignored
                        (base(), 4, [0x3FF0000000000000, 0x7FF8000000000001]),
                        (base(z=1), 4, [0, 0]),
                        (base(), 5, [0x4000000000000000, 0x7FF8000000000001]),
                        (base(), 0xFFFF,
                         [0x4000000000000000, 0xFFF8000000000002])):
                    m = run(mod, raw, {1: old, 2: src1, 3: src2}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_bits(want), (raw, mask))
                m = run(mod, HIGH, {10: src1, 11: src2}, k={7: 1})
                self.assertEqual(m.xmm[9], pack_bits(
                    [0x4000000000000000, 0x7FF8000000000001]))
                m = run(mod, MEM, {1: old, 2: src1}, {0: 0x1000},
                        {0x1000: src2}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3FF0000000000000, 0xFFF8000000000002]))
                m = run(mod, MEM16, {1: old, 2: src1}, {0: 0x1000},
                        {0x1000: pack_bits([0, 0]),
                         0x1010: src2}, k={2: 3})
                self.assertEqual(m.xmm[1], src2)
                # alias dest = first source (native)
                m = run(mod, ALIAS1, {1: old, 3: src2}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x4000000000000000, 0x2222222222222222]))
                m = run(mod, ALIAS1_Z, {1: old, 3: src2}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x4000000000000000, 0]))
                m = run(mod, ALIAS1, {1: old, 3: src2}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x1111111111111111, 0xFFF8000000000002]))
                # alias dest = second source (native)
                m = run(mod, ALIAS2, {2: src1, 3: old}, k={2: 1})
                self.assertEqual(m.xmm[3], pack_bits(
                    [0x1111111111111111, 0x7FF8000000000001]))
                m = run(mod, ALIAS2_Z, {2: src1, 3: old}, k={2: 1})
                self.assertEqual(m.xmm[3], pack_bits(
                    [0x1111111111111111, 0]))
                m = run(mod, ALIAS2, {2: src1, 3: old}, k={2: 2})
                self.assertEqual(m.xmm[3], pack_bits(
                    [0x3FF0000000000000, 0x2222222222222222]))


if __name__ == "__main__":
    unittest.main()
