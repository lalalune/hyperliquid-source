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


# vpmovusdb xmm1, xmm2 / xmm11, xmm12 (objdump-verified EVEX)
CASE = [0x62, 0xF2, 0x7E, 0x08, 0x11, 0xD1]
HIGH = [0x62, 0x52, 0x7E, 0x08, 0x11, 0xE3]
# vpmovusdb dword ptr [rcx], xmm2 / [rcx+4] (disp8=1, x4)
MEM = [0x62, 0xF2, 0x7E, 0x08, 0x11, 0x11]
DISP8 = [0x62, 0xF2, 0x7E, 0x08, 0x11, 0x51, 0x01]
# vpmovusdb dword ptr [rax+rcx*2+8], xmm2 (SIB, disp8=2)
SIB = [0x62, 0xF2, 0x7E, 0x08, 0x11, 0x54, 0x48, 0x02]
# vpmovusdb dword ptr [r8+r9*4+8], xmm2 (EVEX.X/B GPR ext)
SIBHI = [0x62, 0x92, 0x7E, 0x08, 0x11, 0x54, 0x88, 0x02]
# vpmovusdb dword ptr [rip+16], xmm2
RIP = [0x62, 0xF2, 0x7E, 0x08, 0x11, 0x15, 0x10, 0x00, 0x00, 0x00]

# Native vectors (AVX512BW/VL): 4 dword lanes saturate
# unsigned to bytes in the low 32 bits, upper bits zeroed.
# dwords 0, 255, 256, 42
SRC = 0x0000002A00000100000000FF00000000
EXPECT = 0x2AFFFF00
# dwords 0xffffffff, 128, 127, 0x80000000
SRC2 = 0x800000000000007F00000080FFFFFFFF
EXPECT2 = 0xFF7F80FF
# dwords 1, 254, 255, 256
SRC3 = 0x00000100000000FF000000FE00000001
EXPECT3 = 0xFFFFFE01
# dwords 256, 0, 0x7fffffff, 200
SRC4 = 0x000000C87FFFFFFF0000000000000100
EXPECT4 = 0xC8FF00FF


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vpmovusdb", ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovusdb", ("x", 11), ("x", 12)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.size),
                                 (("m", 1, None, 1, 0, False), ("x", 2), 6))
                row = dec(mod, DISP8)
                self.assertEqual((row.a, row.size),
                                 (("m", 1, None, 1, 4, False), 7))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.size),
                                 (("m", 0, 1, 2, 8, False), 8))
                row = dec(mod, SIBHI)
                self.assertEqual((row.a, row.size),
                                 (("m", 8, 9, 4, 8, False), 8))
                row = dec(mod, RIP)
                self.assertEqual((row.a, row.size),
                                 (("m", None, None, 1, 26, False), 10))
                # W=1, vvvv != 1111, U=0, V'=0, EVEX.b (reg
                # and mem dest), z aaa=0, L'L=11, pp
                # F2/66/none, m-mmmm 0F3A, legacy 66/REX
                # before EVEX (all native #UD); L'L=01/10,
                # writemask, z+aaa, R' source xmm16-31,
                # X=0 register dest xmm16-31 (native-valid,
                # unmodelled); opcodes 10/12/13/21
                # (vpmovuswb/vpmovusqb/vpmovusdw/vpmovsdb)
                # are different instructions; no VEX form
                for raw in ([0x62, 0xF2, 0xFE, 0x08, 0x11, 0xD1],
                            [0x62, 0xF2, 0x6E, 0x08, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7A, 0x08, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x00, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x11, 0x11],
                            [0x62, 0xF2, 0x7E, 0x88, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x68, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x08, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x08, 0x11, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x08, 0x11, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x11, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x28, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x48, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x09, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x89, 0x11, 0xD1],
                            [0x62, 0xE2, 0x7E, 0x08, 0x11, 0xD1],
                            [0x62, 0xB2, 0x7E, 0x08, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x10, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x12, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x13, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x21, 0xD1],
                            [0xC4, 0xE2, 0x7D, 0x11, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for src, expect in ((SRC, EXPECT), (SRC2, EXPECT2),
                                    (SRC3, EXPECT3), (SRC4, EXPECT4)):
                    m = run(mod, CASE, {1: (1 << 128) - 1, 2: src})
                    self.assertEqual(m.xmm[1], expect)
                    self.assertEqual(m.xmm[2], src)
                m = run(mod, HIGH, {11: (1 << 128) - 1, 12: SRC2})
                self.assertEqual(m.xmm[11], EXPECT2)
                # vpmovusdb xmm2, xmm2 (dest aliases source)
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x11, 0xD2],
                        {2: SRC})
                self.assertEqual(m.xmm[2], EXPECT)
                # Memory dest writes exactly 4 bytes,
                # neighbours keep the 0xAA sentinel
                sent = int.from_bytes(b"\xaa" * 16, "little")
                m = run(mod, MEM, {2: SRC}, regs={1: 0x1000},
                        mem={0x1000: sent})
                self.assertEqual(m.memory.bytes_at(0x1000, 8),
                                 EXPECT.to_bytes(4, "little") + b"\xaa" * 4)
                # disp8 scaled by 4: [rcx+4]
                m = run(mod, DISP8, {2: SRC2}, regs={1: 0x1000},
                        mem={0x1000: sent})
                self.assertEqual(m.memory.bytes_at(0x1000, 12),
                                 b"\xaa" * 4
                                 + EXPECT2.to_bytes(4, "little")
                                 + b"\xaa" * 4)
                # SIB [rax+rcx*2+8] = 0x1000+4+8
                m = run(mod, SIB, {2: SRC3}, regs={0: 0x1000, 1: 2},
                        mem={0x1000: sent})
                self.assertEqual(m.memory.bytes_at(0x1008, 8),
                                 b"\xaa" * 4
                                 + EXPECT3.to_bytes(4, "little"))
                # SIB high GPRs [r8+r9*4+8] = 0x1000+8+8
                m = run(mod, SIBHI, {2: SRC4}, regs={8: 0x1000, 9: 2},
                        mem={0x1010: sent})
                self.assertEqual(m.memory.bytes_at(0x1010, 8),
                                 EXPECT4.to_bytes(4, "little") + b"\xaa" * 4)


if __name__ == "__main__":
    unittest.main()
