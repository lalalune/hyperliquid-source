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


# vpshufb xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x6D, 0x8A if z else 0x0A, 0x00, 0xCB]


HIGH = [0x62, 0x52, 0x2D, 0x0F, 0x00, 0xCB]  # xmm9{k7}, xmm10, xmm11
MEM = [0x62, 0xF2, 0x6D, 0x0A, 0x00, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0x6D, 0x8A, 0x00, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB2, 0x6D, 0x0B, 0x00, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS1 = [0x62, 0xF2, 0x6D, 0x0A, 0x00, 0xD3]  # xmm2{k2}, xmm2, xmm3
ALIAS1_Z = [0x62, 0xF2, 0x6D, 0x8A, 0x00, 0xD3]
ALIAS2 = [0x62, 0xF2, 0x6D, 0x0A, 0x00, 0xDB]  # xmm3{k2}, xmm2, xmm3
ALIAS2_Z = [0x62, 0xF2, 0x6D, 0x8A, 0x00, 0xDB]

OLD = [0xA0 + i for i in range(16)]
S1 = [0x10 + i for i in range(16)]
CTL = [0x00, 0x0F, 0x01, 0x0E, 0x80, 0xFF, 0x8F, 0x03,
       0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x7F]
SHUF = [0x10, 0x1F, 0x11, 0x1E, 0, 0, 0, 0x13,
        0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1F]


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (8 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpshufb", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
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
                # pp none/F3/F2, W=1, m-mmmm 00/0F/0F3A,
                # opcode 64, dest/ctl xmm17/19,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2A, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4A, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x6A, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x02, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0A, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0A, 0x00, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x00, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x00, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x00, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x64, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0A, 0x00, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0A, 0x00, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x0A, 0x00, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x0A, 0x00, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old a0..af, src1 10..1f,
        # control as CTL; one mask bit per byte,
        # clear byte keeps old merging / zero zeroing.
        s1, ctl, old = pack(S1), pack(CTL), pack(OLD)
        f0f0_m = [0xA0, 0xA1, 0xA2, 0xA3, 0, 0, 0, 0x13,
                  0xA8, 0xA9, 0xAA, 0xAB, 0x18, 0x19, 0x1A, 0x1F]
        f0f0_z = [0, 0, 0, 0, 0, 0, 0, 0x13,
                  0, 0, 0, 0, 0x18, 0x19, 0x1A, 0x1F]
        aaaa_m = [0xA0, 0x1F, 0xA2, 0x1E, 0xA4, 0, 0xA6, 0x13,
                  0xA8, 0x15, 0xAA, 0x17, 0xAC, 0x19, 0xAE, 0x1F]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0xFFFF, SHUF),
                        (base(z=1), 0xFFFF, SHUF),
                        (base(), 0, OLD),
                        (base(z=1), 0, [0] * 16),
                        (base(), 0x000F, SHUF[:4] + OLD[4:]),
                        (base(z=1), 0x000F, SHUF[:4] + [0] * 12),
                        (base(), 0xF0F0, f0f0_m),
                        (base(z=1), 0xF0F0, f0f0_z),
                        (base(), 0xAAAA, aaaa_m),
                        (base(), 0x5555,
                         [0x10, 0xA1, 0x11, 0xA3, 0, 0xA5, 0, 0xA7,
                          0x14, 0xA9, 0x16, 0xAB, 0x18, 0xAD, 0x1A, 0xAF]),
                        # mask bits above bit 15 ignored
                        (base(), 0xFFFF0000, OLD),
                        (base(z=1), 0xFFFF0000, [0] * 16),
                        (base(), 0xFFFFAAAA, aaaa_m)):
                    m = run(mod, raw, {1: old, 2: s1, 3: ctl}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack(want), (raw, mask))
                m = run(mod, HIGH, {10: s1, 11: ctl}, k={7: 0xAAAA})
                self.assertEqual(m.xmm[9], pack(
                    [0, 0x1F, 0, 0x1E, 0, 0, 0, 0x13,
                     0, 0x15, 0, 0x17, 0, 0x19, 0, 0x1F]))
                m = run(mod, MEM, {1: old, 2: s1}, {0: 0x1000},
                        {0x1000: ctl}, k={2: 0xF0F0})
                self.assertEqual(m.xmm[1], pack(f0f0_m))
                m = run(mod, MEM16, {1: old, 2: s1}, {0: 0x1000},
                        {0x1000: 0, 0x1010: ctl}, k={2: 0xF0F0})
                self.assertEqual(m.xmm[1], pack(f0f0_z))
                # alias dest = first source (native)
                m = run(mod, ALIAS1, {2: s1, 3: ctl}, k={2: 0xF0F0})
                self.assertEqual(m.xmm[2], pack(
                    [0x10, 0x11, 0x12, 0x13, 0, 0, 0, 0x13,
                     0x18, 0x19, 0x1A, 0x1B, 0x18, 0x19, 0x1A, 0x1F]))
                m = run(mod, ALIAS1, {2: s1, 3: ctl}, k={2: 0})
                self.assertEqual(m.xmm[2], s1)
                m = run(mod, ALIAS1_Z, {2: s1, 3: ctl}, k={2: 0xF0F0})
                self.assertEqual(m.xmm[2], pack(f0f0_z))
                # alias dest = control (native)
                m = run(mod, ALIAS2, {2: s1, 3: ctl}, k={2: 0xF0F0})
                self.assertEqual(m.xmm[3], pack(
                    [0x00, 0x0F, 0x01, 0x0E, 0, 0, 0, 0x13,
                     0x04, 0x05, 0x06, 0x07, 0x18, 0x19, 0x1A, 0x1F]))
                m = run(mod, ALIAS2, {2: s1, 3: ctl}, k={2: 0xFFFF})
                self.assertEqual(m.xmm[3], pack(SHUF))
                m = run(mod, ALIAS2_Z, {2: s1, 3: ctl}, k={2: 0xF0F0})
                self.assertEqual(m.xmm[3], pack(f0f0_z))


if __name__ == "__main__":
    unittest.main()
