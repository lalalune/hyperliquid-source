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


# vpmovsqw xmm1, xmm2 (objdump-verified EVEX)
CASE = [0x62, 0xF2, 0x7E, 0x08, 0x24, 0xD1]
# vpmovsqw xmm11, xmm12 (high registers)
HIGH = [0x62, 0x52, 0x7E, 0x08, 0x24, 0xE3]

# Native vectors (AVX512F/VL): 2 signed qword lanes
# saturate to words in the low 32 bits, upper 96
# bits zeroed.
VECTORS = [
    # qwords 32767, 32768 -> words 7fff 7fff
    (0x00000000000080000000000000007FFF, 0x7FFF7FFF),
    # qwords -32768, -32769 -> words 8000 8000
    (0xFFFFFFFFFFFF7FFFFFFFFFFFFFFF8000, 0x80008000),
    # qwords 42, -42 -> words 002a ffd6
    (0xFFFFFFFFFFFFFFD6000000000000002A, 0xFFD6002A),
    # qwords INT64_MAX, INT64_MIN -> words 7fff 8000
    (0x80000000000000007FFFFFFFFFFFFFFF, 0x80007FFF),
    # qwords 65535, -1 -> words 7fff ffff
    (0xFFFFFFFFFFFFFFFF000000000000FFFF, 0xFFFF7FFF),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vpmovsqw", ("x", 1), ("x", 2), 6, 32))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovsqw", ("x", 11), ("x", 12)))
                # Memory dest m32 (native-valid,
                # unmodelled, rejected explicitly); W=1,
                # vvvv != 1111, U=0, V'=0, EVEX.b, z aaa=0,
                # L'L=11, pp F2/none, m-mmmm 0F/0F3A, legacy
                # 66/REX before EVEX (all native #UD);
                # L'L=01/10, writemask, z+aaa, R'/X xmm16-31
                # forms (native-valid, unmodelled); pp=66
                # (vpmovsxwq, also its VEX form) and opcodes 14/25/34
                # (vpmovusqw/vpmovsqd/vpmovqw) are different
                # instructions
                for raw in ([0x62, 0xF2, 0x7E, 0x08, 0x24, 0x11],
                            [0x62, 0xF2, 0x7E, 0x08, 0x24, 0x51, 0x01],
                            [0x62, 0xF2, 0xFE, 0x08, 0x24, 0xD1],
                            [0x62, 0xF2, 0x6E, 0x08, 0x24, 0xD1],
                            [0x62, 0xF2, 0x7A, 0x08, 0x24, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x00, 0x24, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x24, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x24, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x68, 0x24, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x08, 0x24, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x08, 0x24, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x24, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x08, 0x24, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x24, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x24, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x28, 0x24, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x48, 0x24, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x09, 0x24, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x89, 0x24, 0xD1],
                            [0x62, 0xE2, 0x7E, 0x08, 0x24, 0xD1],
                            [0x62, 0xB2, 0x7E, 0x08, 0x24, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x24, 0xD1],
                            [0xC4, 0xE2, 0x7D, 0x24, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x25, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x34, 0xD1]):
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
                # vpmovsqw xmm2, xmm2
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x24, 0xD2],
                        {2: VECTORS[3][0]})
                self.assertEqual(m.xmm[2], VECTORS[3][1])


if __name__ == "__main__":
    unittest.main()
