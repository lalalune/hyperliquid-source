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


# vpcompressq xmm1, xmm2 / xmm11, xmm12 (objdump-verified EVEX)
CASE = [0x62, 0xF2, 0xFD, 0x08, 0x8B, 0xD1]
HIGH = [0x62, 0x52, 0xFD, 0x08, 0x8B, 0xE3]

# Native vectors (AVX512F/VL): unmasked selects both
# qword lanes, dest is the source unchanged.
SRC = 0x99AABBCCDDEEFF001122334455667788
SRC2 = 0x000100000000ABCD0000000000000000
SRC3 = 0x8000000000000000FFFFFFFFFFFFFFFF
SRC4 = 0x0123456789ABCDEFFEDCBA9876543210


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vpcompressq", ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpcompressq", ("x", 11), ("x", 12)))
                # Memory dest incl. disp8/SIB, writemask,
                # z+aaa, L'L=01/10, R'/X xmm16-31 forms
                # (native-valid, unmodelled; memory dest
                # rejected explicitly); vvvv != 1111, U=0,
                # V'=0, EVEX.b (reg and mem), z aaa=0,
                # L'L=11, pp F3/F2/none, m-mmmm 0F/0F3A,
                # VEX form, legacy 66/REX before EVEX
                # (all native #UD); W=0 (vpcompressd) and
                # opcode 89 (vpexpandq) are different
                # instructions
                for raw in ([0x62, 0xF2, 0xFD, 0x08, 0x8B, 0x11],
                            [0x62, 0xF2, 0xFD, 0x08, 0x8B, 0x51, 0x02],
                            [0x62, 0xF2, 0xFD, 0x08, 0x8B, 0x54, 0x91, 0x02],
                            [0x62, 0xF2, 0xFD, 0x09, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x89, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x28, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x48, 0x8B, 0xD1],
                            [0x62, 0xB2, 0xFD, 0x08, 0x8B, 0xD1],
                            [0x62, 0xE2, 0xFD, 0x08, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xED, 0x08, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xF9, 0x08, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x00, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x18, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x18, 0x8B, 0x11],
                            [0x62, 0xF2, 0xFD, 0x88, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x68, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFE, 0x08, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFF, 0x08, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFC, 0x08, 0x8B, 0xD1],
                            [0x62, 0xF1, 0xFD, 0x08, 0x8B, 0xD1],
                            [0x62, 0xF3, 0xFD, 0x08, 0x8B, 0xD1],
                            [0x66, 0x62, 0xF2, 0xFD, 0x08, 0x8B, 0xD1],
                            [0x48, 0x62, 0xF2, 0xFD, 0x08, 0x8B, 0xD1],
                            [0xC4, 0xE2, 0xFD, 0x8B, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x08, 0x89, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for src in (SRC, SRC2, SRC3, SRC4):
                    m = run(mod, CASE, {1: (1 << 128) - 1, 2: src})
                    self.assertEqual(m.xmm[1], src)
                    self.assertEqual(m.xmm[2], src)
                m = run(mod, HIGH, {11: (1 << 128) - 1, 12: SRC3})
                self.assertEqual(m.xmm[11], SRC3)
                # vpcompressq xmm2, xmm2 (dest aliases source)
                m = run(mod, [0x62, 0xF2, 0xFD, 0x08, 0x8B, 0xD2],
                        {2: SRC2})
                self.assertEqual(m.xmm[2], SRC2)


if __name__ == "__main__":
    unittest.main()
