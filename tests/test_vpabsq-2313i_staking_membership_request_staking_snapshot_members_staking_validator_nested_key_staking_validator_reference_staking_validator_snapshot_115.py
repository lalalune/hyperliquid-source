import pathlib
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


# vpabsq xmm1, xmm2 (EVEX.128.66.0F38.W1 1F /r)
CASE = [0x62, 0xF2, 0xFD, 0x08, 0x1F, 0xCA]
# vpabsq xmm11, xmm10 (high registers)
HIGH = [0x62, 0x52, 0xFD, 0x08, 0x1F, 0xDA]
# vpabsq xmm1, [rcx] and [rcx+16] (disp8 scaled by 16)
MEM = [0x62, 0xF2, 0xFD, 0x08, 0x1F, 0x09]
MEM16 = [0x62, 0xF2, 0xFD, 0x08, 0x1F, 0x49, 0x01]
# broadcast forms: vpabsq xmm1, qword [rcx]{1to2} (EVEX.b),
# [rcx+8]{1to2} (disp8 scaled by 8)
BCAST = [0x62, 0xF2, 0xFD, 0x18, 0x1F, 0x09]
BCAST8 = [0x62, 0xF2, 0xFD, 0x18, 0x1F, 0x49, 0x01]

INT64_MIN = 0x8000000000000000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.size, row.cc),
                                 ("vpabsq", ("x", 1), ("x", 2), 6, 0))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 10)))
                row = dec(mod, MEM)
                self.assertEqual(row.b, ("m", 1, None, 1, 0, False))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, BCAST8)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 1, None, 1, 8, False), 1, 7))
                # L'L=01/10, pp none/F3/F2, m-mmmm 0F/0F3A,
                # W=0, EVEX.vvvv != 1111, EVEX.V'=0, z with
                # aaa=0, writemask aaa=1 (unsupported),
                # EVEX.b with a register source, EVEX.R'=0
                # (dest xmm16+), other opcode, legacy prefix
                # or REX before EVEX, and the VEX form
                for raw in ([0x62, 0xF2, 0xFD, 0x28, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x48, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFC, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFE, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFF, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF3, 0xFD, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xAD, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x00, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x88, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x09, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x18, 0x1F, 0xCA],
                            [0x62, 0xE2, 0xFD, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x08, 0x1E, 0xCA],
                            [0x66, 0x62, 0xF2, 0xFD, 0x08, 0x1F, 0xCA],
                            [0x48, 0x62, 0xF2, 0xFD, 0x08, 0x1F, 0xCA],
                            [0xC4, 0xE2, 0xFD, 0x1F, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="register"):
                # Native vectors: [INT64_MIN, -1] -> [INT64_MIN, 1]
                m = run(mod, CASE, {2: INT64_MIN | 0xFFFFFFFFFFFFFFFF << 64})
                self.assertEqual(m.xmm[1], INT64_MIN | 1 << 64)
                self.assertEqual(m.xmm[2], INT64_MIN | 0xFFFFFFFFFFFFFFFF << 64)
                m = run(mod, CASE, {2: 0 | 5 << 64})
                self.assertEqual(m.xmm[1], 5 << 64)
                m = run(mod, CASE, {2: (-5 & MASK64) | (-123456789 & MASK64) << 64})
                self.assertEqual(m.xmm[1], 5 | 123456789 << 64)
                m = run(mod, CASE, {2: 0x7FFFFFFFFFFFFFFF | (-9223372036854775807 & MASK64) << 64})
                self.assertEqual(m.xmm[1], 0x7FFFFFFFFFFFFFFF | 9223372036854775807 << 64)
            with self.subTest(mod=mod.__name__, op="mem-and-broadcast"):
                src = (-9 & MASK64) | 10 << 64
                m = run(mod, MEM, {}, {1: 0x1000}, {0x1000: src})
                self.assertEqual(m.xmm[1], 9 | 10 << 64)
                m = run(mod, MEM16, {}, {1: 0x1000}, {0x1010: src})
                self.assertEqual(m.xmm[1], 9 | 10 << 64)
                m = run(mod, BCAST, {}, {1: 0x1000}, {0x1000: -11 & MASK64})
                self.assertEqual(m.xmm[1], 11 | 11 << 64)
                m = run(mod, BCAST8, {}, {1: 0x1000}, {0x1008: -11 & MASK64})
                self.assertEqual(m.xmm[1], 11 | 11 << 64)
            with self.subTest(mod=mod.__name__, op="high-and-alias"):
                m = run(mod, HIGH, {10: (-7 & MASK64) | INT64_MIN << 64})
                self.assertEqual(m.xmm[11], 7 | INT64_MIN << 64)
                # vpabsq xmm1, xmm1: dest aliases source
                m = run(mod, [0x62, 0xF2, 0xFD, 0x08, 0x1F, 0xC9],
                        {1: (-7 & MASK64) | INT64_MIN << 64})
                self.assertEqual(m.xmm[1], 7 | INT64_MIN << 64)


MASK64 = (1 << 64) - 1


if __name__ == "__main__":
    unittest.main()
