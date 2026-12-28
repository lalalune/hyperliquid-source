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


# vexpandpd xmm1{k2}, xmm2 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0xFD, 0x8A if z else 0x0A, 0x88, 0xCA]


HIGH = [0x62, 0x52, 0xFD, 0x0F, 0x88, 0xCB]  # xmm9{k7}, xmm11
HIGH_Z = [0x62, 0x52, 0xFD, 0x8F, 0x88, 0xCB]
MEM = [0x62, 0xF2, 0xFD, 0x0A, 0x88, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF2, 0xFD, 0x8A, 0x88, 0x48, 0x02]  # {z} [rax+16]
SIB = [0x62, 0xB2, 0xFD, 0x0B, 0x88, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF2, 0xFD, 0x0A, 0x88, 0xC9]  # xmm1{k2}, xmm1
ALIAS_Z = [0x62, 0xF2, 0xFD, 0x8A, 0x88, 0xC9]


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
                                 ("vexpandpd", ("x", 1), ("x", 2), 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                # unmasked, z without mask, EVEX.b (register
                # and memory), L'L, V'=0, EVEX.vvvv other
                # than 1111, vexpandps (W=0), vpexpandq
                # (opcode 89), vcompresspd (opcode 8A), pp
                # other than 66, U=0, m-mmmm 00/0F/0F3A,
                # dest/src xmm17/19, reserved P0 bit,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0xFD, 0x08, 0x88, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x88, 0x88, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x1A, 0x88, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x1A, 0x88, 0x08],
                            [0x62, 0xF2, 0xFD, 0x2A, 0x88, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x4A, 0x88, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x6A, 0x88, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x02, 0x88, 0xCA],
                            [0x62, 0xF2, 0xF5, 0x0A, 0x88, 0xCA],
                            [0x62, 0xF2, 0x85, 0x0A, 0x88, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x88, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x89, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x8A, 0xCA],
                            [0x62, 0xF2, 0xFC, 0x0A, 0x88, 0xCA],
                            [0x62, 0xF2, 0xFF, 0x0A, 0x88, 0xCA],
                            [0x62, 0xF2, 0xFE, 0x0A, 0x88, 0xCA],
                            [0x62, 0xF2, 0xF9, 0x0A, 0x88, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x88, 0xCA],
                            [0x62, 0xF0, 0xFD, 0x0A, 0x88, 0xCA],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x88, 0xCA],
                            [0x62, 0xE2, 0xFD, 0x0A, 0x88, 0xCA],
                            [0x62, 0xB2, 0xFD, 0x0A, 0x88, 0xCB],
                            [0x62, 0xF6, 0xFD, 0x0A, 0x88, 0xCA],
                            [0x66, 0x62, 0xF2, 0xFD, 0x0A, 0x88, 0xCA],
                            [0x48, 0x62, 0xF2, 0xFD, 0x0A, 0x88, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src=[1.0,-2.5], old dest
        # distinct qwords. The mask is a selector:
        # set bits take source qwords in sequence,
        # clear bits keep old dest merging or zero
        # zeroing and consume no source lane, so
        # mask 0x2 puts src lane 0 in dest lane 1.
        src = pack_bits([0x3FF0000000000000, 0xC004000000000000])
        old = pack_bits([0x1111111111111111, 0x2222222222222222])
        s = [0x3FF0000000000000, 0xC004000000000000]
        o = [0x1111111111111111, 0x2222222222222222]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 3, s),
                        (base(z=1), 3, s),
                        (base(), 0, o),
                        (base(z=1), 0, [0, 0]),
                        (base(), 1, [s[0], o[1]]),
                        (base(z=1), 1, [s[0], 0]),
                        (base(), 2, [o[0], s[0]]),
                        (base(z=1), 2, [0, s[0]]),
                        # mask bits above lane 1 ignored
                        (base(), 4, o),
                        (base(z=1), 4, [0, 0]),
                        (base(), 5, [s[0], o[1]]),
                        (base(z=1), 5, [s[0], 0]),
                        (base(), 7, s),
                        (base(), 0xFFFF, s)):
                    m = run(mod, raw, {1: old, 2: src}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_bits(want), (raw, mask))
                m = run(mod, HIGH, {9: old, 11: src}, k={7: 2})
                self.assertEqual(m.xmm[9], pack_bits([o[0], s[0]]))
                m = run(mod, HIGH_Z, {9: old, 11: src}, k={7: 2})
                self.assertEqual(m.xmm[9], pack_bits([0, s[0]]))
                # mem128 source (native [rax]=src, mask 2)
                m = run(mod, MEM, {1: old}, regs={0: 0x1000},
                        mem={0x1000: src}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits([o[0], s[0]]))
                # alias dest = source (native)
                m = run(mod, ALIAS, {1: src}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits([s[0], s[0]]))
                m = run(mod, ALIAS, {1: src}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits(s))
                m = run(mod, ALIAS, {1: src}, k={2: 0})
                self.assertEqual(m.xmm[1], src)
                m = run(mod, ALIAS_Z, {1: src}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits([0, s[0]]))
                m = run(mod, ALIAS_Z, {1: src}, k={2: 0})
                self.assertEqual(m.xmm[1], 0)
                # distinct qword patterns: selector order
                pat = pack_bits([0x0123456789ABCDEF,
                                 0xFEDCBA9876543210])
                m = run(mod, base(), {1: old, 2: pat}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [o[0], 0x0123456789ABCDEF]))
                m = run(mod, base(z=1), {1: old, 2: pat}, k={2: 3})
                self.assertEqual(m.xmm[1], pat)


if __name__ == "__main__":
    unittest.main()
