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


# vexpandps xmm1{k2}, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x7D, 0x8A if z else 0x0A, 0x88, 0xCB]


HIGH = [0x62, 0x52, 0x7D, 0x0F, 0x88, 0xCB]  # xmm9{k7}, xmm11
MEM = [0x62, 0xF2, 0x7D, 0x0A, 0x88, 0x08]  # xmm1{k2}, [rax]
MEM_Z = [0x62, 0xF2, 0x7D, 0x8A, 0x88, 0x08]
MEM16 = [0x62, 0xF2, 0x7D, 0x0A, 0x88, 0x48, 0x04]  # [rax+16], disp8=4 scaled by 4
MEMNEG = [0x62, 0xF2, 0x7D, 0x0A, 0x88, 0x48, 0xFC]  # [rax-16]
SIB = [0x62, 0xB2, 0x7D, 0x0B, 0x88, 0x0C, 0x01]  # [rcx+r8]{k3}
ALIAS = [0x62, 0xF2, 0x7D, 0x0A, 0x88, 0xC9]  # xmm1{k2}, xmm1


def pack_dwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFFFFFF) << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vexpandps", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 1 << 3)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc), (("x", 9), ("x", 11), 7))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc), (("m", 1, 8, 1, 0, False), 3))
                # unmasked, z without mask, EVEX.b
                # register/memory, L'L, V'=0,
                # vvvv not 1111, pp none/F3/F2,
                # W=1, fixed-bit clear, m-mmmm
                # 00/0F/0F3A, opcode 87/89,
                # dest17/src19, reserved P0 bit,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x88, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x88, 0x88, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x88, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x88, 0x08],
                            [0x62, 0xF2, 0x7D, 0x2A, 0x88, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x4A, 0x88, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x6A, 0x88, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x02, 0x88, 0xCB],
                            [0x62, 0xF2, 0x75, 0x0A, 0x88, 0xCB],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x88, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x88, 0xCB],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x88, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x88, 0xCB],
                            [0x62, 0xF2, 0x79, 0x0A, 0x88, 0xCB],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x88, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x88, 0xCB],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x88, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x87, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x89, 0xCB],
                            [0x62, 0xE2, 0x7D, 0x0A, 0x88, 0xCB],
                            [0x62, 0xB2, 0x7D, 0x0A, 0x88, 0xCB],
                            [0x62, 0xF6, 0x7D, 0x0A, 0x88, 0xCB],
                            [0x66, 0x62, 0xF2, 0x7D, 0x0A, 0x88, 0xCB],
                            [0x48, 0x62, 0xF2, 0x7D, 0x0A, 0x88, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest A, source S;
        # set mask lanes take source dwords
        # sequentially (mask 0x5 -> S0, old1, S1,
        # old3), clear lanes merge or zero.
        a = [0xA0000001, 0xA0000002, 0xA0000003, 0xA0000004]
        s = [0x11111111, 0x22222222, 0x33333333, 0x44444444]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0xF, s),
                        (base(z=1), 0xF, s),
                        (base(), 0, a),
                        (base(z=1), 0, [0, 0, 0, 0]),
                        (base(), 0x5, [s[0], a[1], s[1], a[3]]),
                        (base(z=1), 0x5, [s[0], 0, s[1], 0]),
                        (base(), 0xA, [a[0], s[0], a[2], s[1]]),
                        (base(z=1), 0xA, [0, s[0], 0, s[1]]),
                        (base(), 0x8, [a[0], a[1], a[2], s[0]]),
                        (base(z=1), 0x1, [s[0], 0, 0, 0]),
                        # mask bits above lane 3 ignored
                        (base(), 0x10, a),
                        (base(z=1), 0x10, [0, 0, 0, 0]),
                        (base(), 0xFFFF, s)):
                    m = run(mod, raw, {1: pack_dwords(a), 3: pack_dwords(s)},
                            k={2: mask})
                    self.assertEqual(m.xmm[1], pack_dwords(want), (raw, mask))
                m = run(mod, HIGH, {9: pack_dwords(a), 11: pack_dwords(s)},
                        k={7: 0x5})
                self.assertEqual(m.xmm[9], pack_dwords([s[0], a[1], s[1], a[3]]))
                m = run(mod, MEM, {1: pack_dwords(a)}, {0: 0x1000},
                        {0x1000: pack_dwords(s)}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_dwords([s[0], a[1], s[1], a[3]]))
                m = run(mod, MEM_Z, {1: pack_dwords(a)}, {0: 0x1000},
                        {0x1000: pack_dwords(s)}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_dwords([s[0], 0, s[1], 0]))
                m = run(mod, MEM16, {1: pack_dwords(a)}, {0: 0x1000},
                        {0x1010: pack_dwords(s)}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_dwords(s))
                m = run(mod, SIB, {1: pack_dwords(a)}, {1: 0x1000, 8: 0x10},
                        {0x1010: pack_dwords(s)}, k={3: 0xA})
                self.assertEqual(m.xmm[1], pack_dwords([a[0], s[0], a[2], s[1]]))
                # alias dest = source (native): source
                # snapshot read before write
                m = run(mod, ALIAS, {1: pack_dwords(a)}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_dwords([a[0], a[1], a[1], a[3]]))


if __name__ == "__main__":
    unittest.main()
