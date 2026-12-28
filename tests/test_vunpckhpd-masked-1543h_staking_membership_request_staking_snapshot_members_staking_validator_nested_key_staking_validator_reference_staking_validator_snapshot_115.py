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


# vunpckhpd xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0xED, 0x8A if z else 0x0A, 0x15, 0xCB]


HIGH = [0x62, 0x51, 0xAD, 0x0F, 0x15, 0xCB]  # xmm9{k7}, xmm10, xmm11
MEM = [0x62, 0xF1, 0xED, 0x0A, 0x15, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF1, 0xED, 0x8A, 0x15, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB1, 0xED, 0x0B, 0x15, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS1 = [0x62, 0xF1, 0xF5, 0x0A, 0x15, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS1Z = [0x62, 0xF1, 0xF5, 0x8A, 0x15, 0xCB]
ALIAS2 = [0x62, 0xF1, 0xED, 0x0A, 0x15, 0xDB]  # xmm3{k2}, xmm2, xmm3
ALIAS2Z = [0x62, 0xF1, 0xED, 0x8A, 0x15, 0xDB]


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
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vunpckhpd", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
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
                # pp none/F3/F2, W=0, m-mmmm 00/0F38/0F3A,
                # opcode 14/16, dest/src2 xmm17/19, legacy
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0xED, 0x08, 0x15, 0xCB],
                            [0x62, 0xF1, 0xED, 0x88, 0x15, 0xCB],
                            [0x62, 0xF1, 0xED, 0x1A, 0x15, 0xCB],
                            [0x62, 0xF1, 0xED, 0x2A, 0x15, 0xCB],
                            [0x62, 0xF1, 0xED, 0x4A, 0x15, 0xCB],
                            [0x62, 0xF1, 0xED, 0x6A, 0x15, 0xCB],
                            [0x62, 0xF1, 0xED, 0x02, 0x15, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x0A, 0x15, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x0A, 0x15, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x0A, 0x15, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x15, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0x15, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x15, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0x15, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x14, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x16, 0xCB],
                            [0x62, 0xE1, 0xED, 0x0A, 0x15, 0xCB],
                            [0x62, 0xB1, 0xED, 0x0A, 0x15, 0xCB],
                            [0x66, 0x62, 0xF1, 0xED, 0x0A, 0x15, 0xCB],
                            [0x48, 0x62, 0xF1, 0xED, 0x0A, 0x15, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src1=[1.0,SNaN], src2=[2.0,-QNaN]
        s1 = pack_bits([0x3FF0000000000000, 0x7FF0000000000001])
        s2 = pack_bits([0x4000000000000000, 0xFFF8000000000002])
        old = pack_bits([0x1111111111111111, 0x2222222222222222])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # high-lane interleave, operand order, low
                # lanes ignored, NaN payloads unquieted
                m = run(mod, base(), {1: old, 2: s1, 3: s2}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FF0000000000001, 0xFFF8000000000002]))
                m = run(mod, base(), {2: pack([1.0, 3.0]),
                                      3: pack([2.0, 4.0])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack([3.0, 4.0]))
                # per-lane merging / zeroing (native)
                for raw, mask, want in (
                        (base(), 1, [0x7FF0000000000001, 0x2222222222222222]),
                        (base(z=1), 1, [0x7FF0000000000001, 0]),
                        (base(), 2, [0x1111111111111111, 0xFFF8000000000002]),
                        (base(z=1), 2, [0, 0xFFF8000000000002]),
                        (base(), 0, [0x1111111111111111, 0x2222222222222222]),
                        (base(z=1), 0, [0, 0]),
                        # mask bits above lane 1 ignored
                        (base(), 4, [0x1111111111111111, 0x2222222222222222]),
                        (base(z=1), 4, [0, 0]),
                        (base(), 5, [0x7FF0000000000001, 0x2222222222222222]),
                        (base(), 0xFFFF,
                         [0x7FF0000000000001, 0xFFF8000000000002])):
                    m = run(mod, raw, {1: old, 2: s1, 3: s2}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_bits(want), (raw, mask))
                m = run(mod, HIGH, {10: pack([1.0, 3.0]),
                                    11: pack([2.0, 4.0])}, k={7: 3})
                self.assertEqual(m.xmm[9], pack([3.0, 4.0]))
                m = run(mod, MEM, {2: pack([1.0, 3.0])}, {0: 0x1000},
                        {0x1000: pack([2.0, 4.0])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack([3.0, 4.0]))
                m = run(mod, MEM16, {2: pack([1.0, 3.0])}, {0: 0x1000},
                        {0x1000: pack([9.5, 9.5]),
                         0x1010: pack([2.0, 4.0])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack([3.0, 4.0]))
                # alias dest = src1 (native)
                m = run(mod, ALIAS1, {1: pack([1.0, 3.0]),
                                      3: pack([2.0, 4.0])}, k={2: 1})
                self.assertEqual(m.xmm[1], pack([3.0, 3.0]))
                m = run(mod, ALIAS1Z, {1: pack([1.0, 3.0]),
                                       3: pack([2.0, 4.0])}, k={2: 1})
                self.assertEqual(m.xmm[1], pack([3.0, 0.0]))
                m = run(mod, ALIAS1, {1: pack([1.0, 3.0]),
                                      3: pack([2.0, 4.0])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack([3.0, 4.0]))
                # alias dest = src2
                m = run(mod, ALIAS2, {2: pack([1.0, 3.0]),
                                      3: pack([2.0, 4.0])}, k={2: 2})
                self.assertEqual(m.xmm[3], pack([2.0, 4.0]))
                m = run(mod, ALIAS2, {2: pack([1.0, 3.0]),
                                      3: pack([2.0, 4.0])}, k={2: 1})
                self.assertEqual(m.xmm[3], pack([3.0, 4.0]))
                m = run(mod, ALIAS2Z, {2: pack([1.0, 3.0]),
                                       3: pack([2.0, 4.0])}, k={2: 2})
                self.assertEqual(m.xmm[3], pack([0.0, 4.0]))


if __name__ == "__main__":
    unittest.main()
