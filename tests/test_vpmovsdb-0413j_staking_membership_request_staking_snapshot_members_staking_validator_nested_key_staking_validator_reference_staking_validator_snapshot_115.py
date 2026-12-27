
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


# vpmovsdb xmm1, xmm2 (objdump-verified EVEX)
CASE = [0x62, 0xF2, 0x7E, 0x08, 0x21, 0xD1]
# vpmovsdb xmm11, xmm12 (high registers)
HIGH = [0x62, 0x52, 0x7E, 0x08, 0x21, 0xE3]
# vpmovsdb dword ptr [rcx], xmm2
MEM = [0x62, 0xF2, 0x7E, 0x08, 0x21, 0x11]
# vpmovsdb dword ptr [rcx+4], xmm2 (disp8=1, scaled by 4)
MEMDISP = [0x62, 0xF2, 0x7E, 0x08, 0x21, 0x51, 0x01]
# vpmovsdb dword ptr [rcx-4], xmm2 (disp8=-1)
MEMNEG = [0x62, 0xF2, 0x7E, 0x08, 0x21, 0x51, 0xFF]
# vpmovsdb dword ptr [rcx+r8], xmm2 (SIB, EVEX.X index ext)
SIB = [0x62, 0xB2, 0x7E, 0x08, 0x21, 0x14, 0x01]
# vpmovsdb dword ptr [rcx+rax*4+8], xmm2 (disp8=2)
SCALED = [0x62, 0xF2, 0x7E, 0x08, 0x21, 0x54, 0x81, 0x02]

# Native vectors (AVX512F/VL): 4 signed dword lanes
# saturate to bytes in the low 32 bits, upper 96
# bits zeroed.
VECTORS = [
    # dwords 127, 128, -128, -129 -> 7f 7f 80 80
    (0xFFFFFF7FFFFFFF80000000800000007F, 0x80807F7F),
    # dwords 42, -42, 255, -1 -> 2a d6 7f ff
    (0xFFFFFFFF000000FFFFFFFFD60000002A, 0xFF7FD62A),
    # dwords INT32_MAX, INT32_MIN, 0, 1 -> 7f 80 00 01
    (0x0000000100000000800000007FFFFFFF, 0x0100807F),
    # dwords -127, 126, -256, 256 -> 81 7e 80 7f
    (0x00000100FFFFFF000000007EFFFFFF81, 0x7F807E81),
    # dwords 1000, -1000, 127, -128 -> 7f 80 7f 80
    (0xFFFFFF800000007FFFFFFC18000003E8, 0x807F807F),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vpmovsdb", ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovsdb", ("x", 11), ("x", 12)))
                row = dec(mod, MEM)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 ("vpmovsdb", ("m", 1, None, 1, 0, False),
                                  ("x", 2), 6))
                row = dec(mod, MEMDISP)
                self.assertEqual((row.a, row.size),
                                 (("m", 1, None, 1, 4, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.a, ("m", 1, None, 1, -4, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.size),
                                 (("m", 1, 8, 1, 0, False), 7))
                row = dec(mod, SCALED)
                self.assertEqual((row.a, row.size),
                                 (("m", 1, 0, 4, 8, False), 8))
                # W=1, vvvv != 1111, U=0, V'=0, EVEX.b,
                # z aaa=0, L'L=11, pp F2/none, m-mmmm
                # 0F/0F3A/00, legacy 66/REX before EVEX,
                # VEX (all native #UD); L'L=01/10,
                # writemask, z+aaa, R'/X xmm16-31 forms
                # (native-valid, unmodelled); pp=66
                # (vpmovsxbd) and opcodes 11/31/20/23
                # (vpmovusdb/vpmovdb/vpmovswb/vpmovsdw)
                # are different instructions
                for raw in ([0x62, 0xF2, 0xFE, 0x08, 0x21, 0xD1],
                            [0x62, 0xF2, 0x6E, 0x08, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7A, 0x08, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x00, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x68, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x08, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x08, 0x21, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x21, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x08, 0x21, 0xD1],
                            [0x62, 0xF0, 0x7E, 0x08, 0x21, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x21, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x21, 0xD1],
                            [0xC5, 0xF8, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x28, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x48, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x09, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x89, 0x21, 0xD1],
                            [0x62, 0xE2, 0x7E, 0x08, 0x21, 0xC9],
                            [0x62, 0xB2, 0x7E, 0x08, 0x21, 0xD0],
                            [0x62, 0xF2, 0x7D, 0x08, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x31, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x23, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for src, expect in VECTORS:
                with self.subTest(mod=mod.__name__, src=hex(src)):
                    m = run(mod, CASE, {1: (1 << 128) - 1, 2: src})
                    self.assertEqual(m.xmm[1], expect)
                    self.assertEqual(m.xmm[2], src)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: (1 << 128) - 1, 12: VECTORS[2][0]})
                self.assertEqual(m.xmm[11], VECTORS[2][1])
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpmovsdb xmm2, xmm2
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x21, 0xD2],
                        {2: VECTORS[3][0]})
                self.assertEqual(m.xmm[2], VECTORS[3][1])
            with self.subTest(mod=mod.__name__, op="mem"):
                sent = int.from_bytes(b"\xaa" * 16, "little")
                m = run(mod, MEM, {2: VECTORS[0][0]},
                        regs={1: 0x1000}, mem={0x1000: sent})
                self.assertEqual(m.memory.bytes_at(0x1000, 8),
                                 VECTORS[0][1].to_bytes(4, "little")
                                 + b"\xaa" * 4)
            with self.subTest(mod=mod.__name__, op="memdisp8"):
                sent = int.from_bytes(b"\xaa" * 16, "little")
                m = run(mod, MEMDISP, {2: VECTORS[1][0]},
                        regs={1: 0x1000}, mem={0x1000: sent})
                self.assertEqual(m.memory.bytes_at(0x1000, 8),
                                 b"\xaa" * 4
                                 + VECTORS[1][1].to_bytes(4, "little"))
            with self.subTest(mod=mod.__name__, op="sib"):
                sent = int.from_bytes(b"\xaa" * 16, "little")
                m = run(mod, SIB, {2: VECTORS[4][0]},
                        regs={1: 0x1000, 8: 0x10}, mem={0x1010: sent})
                self.assertEqual(m.memory.bytes_at(0x1010, 8),
                                 VECTORS[4][1].to_bytes(4, "little")
                                 + b"\xaa" * 4)


if __name__ == "__main__":
    unittest.main()
