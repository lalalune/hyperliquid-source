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


# vpmovusqw xmm1, xmm2 / xmm11, xmm12 (objdump-verified EVEX)
CASE = [0x62, 0xF2, 0x7E, 0x08, 0x14, 0xD1]
HIGH = [0x62, 0x52, 0x7E, 0x08, 0x14, 0xE3]

# Native vectors (AVX512BW/VL): 2 qword lanes saturate
# unsigned to words in the low 32 bits, upper bits zeroed.
# qwords 0, 65535
SRC = 0x000000000000FFFF0000000000000000
EXPECT = 0xFFFF0000
# qwords 65536, 42
SRC2 = 0x000000000000002A0000000000010000
EXPECT2 = 0x002AFFFF
# qwords 0xffffffffffffffff, 32768
SRC3 = 0x0000000000008000FFFFFFFFFFFFFFFF
EXPECT3 = 0x8000FFFF
# qwords 65534, 0x8000000000000000
SRC4 = 0x8000000000000000000000000000FFFE
EXPECT4 = 0xFFFFFFFE


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vpmovusqw", ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovusqw", ("x", 11), ("x", 12)))
                # Memory dest m32 (native-valid,
                # unmodelled, rejected explicitly); W=1,
                # vvvv != 1111, U=0, V'=0, EVEX.b, z aaa=0,
                # L'L=11, pp F2/66/none, m-mmmm 0F3A, legacy
                # 66/REX before EVEX (all native #UD);
                # L'L=01/10, writemask, z+aaa, R'/X xmm32-31
                # forms (native-valid, unmodelled); m-mmmm
                # pp=66 (vprorvd), VEX.C5
                # (vunpcklpd) and opcodes
                # 12/13/15/24
                # (vpmovusqb/vpmovusdw/
                # vpmovusqd/vpmovsqw) are
                # different instructions;
                # VEX.C4 is native #UD
                for raw in ([0x62, 0xF2, 0x7E, 0x08, 0x14, 0x11],
                            [0x62, 0xF2, 0x7E, 0x08, 0x14, 0x51, 0x01],
                            [0x62, 0xF2, 0xFE, 0x08, 0x14, 0xD1],
                            [0x62, 0xF2, 0x6E, 0x08, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7A, 0x08, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x00, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x68, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x08, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x08, 0x14, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x14, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x08, 0x14, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x14, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x28, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x48, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x09, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x89, 0x14, 0xD1],
                            [0x62, 0xE2, 0x7E, 0x08, 0x14, 0xD1],
                            [0x62, 0xB2, 0x7E, 0x08, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x12, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x13, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x24, 0xD1],
                            [0xC4, 0xE2, 0x7D, 0x14, 0xD1],
                            [0xC5, 0xF9, 0x14, 0xD1]):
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
                m = run(mod, HIGH, {11: (1 << 128) - 1, 12: SRC3})
                self.assertEqual(m.xmm[11], EXPECT3)
                # vpmovusqw xmm2, xmm2 (dest aliases source)
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x14, 0xD2],
                        {2: SRC2})
                self.assertEqual(m.xmm[2], EXPECT2)


if __name__ == "__main__":
    unittest.main()
