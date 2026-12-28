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
    machine.k = [0xFFFF] * 8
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



# vpmovusqd xmm1{k2}, xmm2 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x7E, 0x8A if z else 0x0A, 0x15, 0xD1]


HIGH = [0x62, 0x52, 0x7E, 0x0F, 0x15, 0xD1]  # xmm9{k7}, xmm10
MEM = [0x62, 0xF2, 0x7E, 0x0A, 0x15, 0x10]  # [rax]{k2}, xmm2
MEM8 = [0x62, 0xF2, 0x7E, 0x0A, 0x15, 0x50, 0x01]  # [rax+8]{k2}
MEMNEG = [0x62, 0xF2, 0x7E, 0x0A, 0x15, 0x50, 0xFF]  # [rax-8]{k2}
SIB = [0x62, 0xB2, 0x7E, 0x0B, 0x15, 0x14, 0x01]  # [rcx+r8]{k3}, xmm2
ALIAS = [0x62, 0xF2, 0x7E, 0x0A, 0x15, 0xD2]  # xmm2{k2}, xmm2
ALIAS_Z = [0x62, 0xF2, 0x7E, 0x8A, 0x15, 0xD2]


def pack_qwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


def pack_dwords(values):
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
                                 ("vpmovusqd", ("x", 1), ("x", 2), 2 << 12, 6, 8))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 10), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 0, None, 1, 0, False), ("x", 2), 2 << 12))
                row = dec(mod, MEM8)
                self.assertEqual((row.a, row.size),
                                 (("m", 0, None, 1, 8, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.a, ("m", 0, None, 1, -8, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                # unmasked, z without mask, zeroing memory
                # destination, EVEX.b register/memory, L'L,
                # V'=0, vvvv, W=1, pp none/66/F2, m-mmmm
                # 00/0F/0F3A, opcode 35/25/14/16, dest/src
                # xmm17/18, legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x7E, 0x08, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x8A, 0x15, 0x10],
                            [0x62, 0xF2, 0x7E, 0x1A, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x1A, 0x15, 0x10],
                            [0x62, 0xF2, 0x7E, 0x2A, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x4A, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x6A, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x02, 0x15, 0xD1],
                            [0x62, 0xF2, 0x76, 0x0A, 0x15, 0xD1],
                            [0x62, 0xF2, 0xFE, 0x0A, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x15, 0xD1],
                            [0x62, 0xF0, 0x7E, 0x0A, 0x15, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x15, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x0A, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x35, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x25, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x16, 0xD1],
                            [0x62, 0xB2, 0x7E, 0x0A, 0x15, 0xD1],
                            [0x62, 0xE2, 0x7E, 0x0A, 0x15, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7E, 0x0A, 0x15, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7E, 0x0A, 0x15, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: source qword is unsigned;
        # above 0xffffffff saturates to 0xffffffff
        # (negative signed qwords saturate high, not
        # to 0). Writemask is per dword lane; clear
        # lanes keep old dest merging or zero zeroing,
        # and the upper 64 bits are always zeroed.
        src = pack_qwords([0xFFFFFFFFFFFFFFFF, 0x100000000])
        oldd = [0x11111111, 0x22222222, 0x33333333, 0x44444444]
        old = pack_dwords(oldd)
        full = [0xFFFFFFFF, 0xFFFFFFFF, 0, 0]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for qwords, want in (
                        ([0xFFFFFFFFFFFFFFFF, 0x100000000], full),
                        ([0x12345678, 0xFFFFFFFFFFFFCFC7],
                         [0x12345678, 0xFFFFFFFF, 0, 0]),
                        ([0xFFFFFFFF, 0x7FFFFFFFFFFFFFFF], full),
                        ([0, 0x80000000], [0, 0x80000000, 0, 0])):
                    m = run(mod, base(), {1: old, 2: pack_qwords(qwords)},
                            k={2: 0x3})
                    self.assertEqual(m.xmm[1], pack_dwords(want), qwords)
                for raw, mask, want in (
                        (base(), 0x3, full),
                        (base(z=1), 0x3, full),
                        (base(), 0, oldd[:2] + [0, 0]),
                        (base(z=1), 0, [0, 0, 0, 0]),
                        (base(), 0x1, [0xFFFFFFFF, 0x22222222, 0, 0]),
                        (base(z=1), 0x1, [0xFFFFFFFF, 0, 0, 0]),
                        (base(), 0x2, [0x11111111, 0xFFFFFFFF, 0, 0]),
                        (base(z=1), 0x2, [0, 0xFFFFFFFF, 0, 0]),
                        (base(), 0x4, oldd[:2] + [0, 0]),
                        (base(z=1), 0x4, [0, 0, 0, 0]),
                        (base(), 0x7, full),
                        (base(), 0xFFFF, full)):
                    m = run(mod, raw, {1: old, 2: src}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_dwords(want), (raw, mask))
                    self.assertEqual(m.xmm[2], src)
                m = run(mod, HIGH, {9: old, 10: src}, k={7: 0x1})
                self.assertEqual(m.xmm[9], pack_dwords(
                    [0xFFFFFFFF, 0x22222222, 0, 0]))
                for raw, mask, want in (
                        (MEM, 0, oldd),
                        (MEM, 0x1, [0xFFFFFFFF, 0x22222222,
                                    0x33333333, 0x44444444]),
                        (MEM, 0x2, [0x11111111, 0xFFFFFFFF,
                                    0x33333333, 0x44444444]),
                        (MEM, 0x3, [0xFFFFFFFF, 0xFFFFFFFF,
                                    0x33333333, 0x44444444])):
                    m = run(mod, raw, {2: src}, {0: 0x1000},
                            {0x1000: old}, k={2: mask})
                    self.assertEqual(m.memory.read(0x1000, 16),
                                     pack_dwords(want), (raw, mask))
                m = run(mod, MEM8, {2: src}, {0: 0x1000},
                        {0x1000: old}, k={2: 0x1})
                self.assertEqual(m.memory.read(0x1000, 8),
                                 pack_dwords(oldd[:2]))
                self.assertEqual(m.memory.read(0x1008, 8), pack_dwords(
                    [0xFFFFFFFF, 0x44444444]))
                m = run(mod, SIB, {2: src}, {1: 0x1000, 8: 0x10},
                        {0x1010: old}, k={3: 0x3})
                self.assertEqual(m.memory.read(0x1010, 16), pack_dwords(
                    [0xFFFFFFFF, 0xFFFFFFFF, 0x33333333, 0x44444444]))
                # alias dest = source (native)
                alias_src = pack_qwords([0x100000000, 0xFFFFFFFFFFFFFFFF])
                m = run(mod, ALIAS, {2: alias_src}, k={2: 0x1})
                self.assertEqual(m.xmm[2], pack_dwords(
                    [0xFFFFFFFF, 0x00000001, 0, 0]))
                m = run(mod, ALIAS, {2: alias_src}, k={2: 0})
                self.assertEqual(m.xmm[2], pack_dwords(
                    [0x00000000, 0x00000001, 0, 0]))
                m = run(mod, ALIAS, {2: alias_src}, k={2: 0x3})
                self.assertEqual(m.xmm[2], pack_dwords(full))
                m = run(mod, ALIAS_Z, {2: alias_src}, k={2: 0x1})
                self.assertEqual(m.xmm[2], pack_dwords(
                    [0xFFFFFFFF, 0, 0, 0]))



if __name__ == "__main__":
    unittest.main()
