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


# vpmovusqw xmm1, xmm2 / vpmovsqw xmm1, xmm2 (EVEX.128)
CASE_US = [0x62, 0xF2, 0x7E, 0x08, 0x14, 0xD1]
CASE_S = [0x62, 0xF2, 0x7E, 0x08, 0x24, 0xD1]
# vpmovusqw xmm11, xmm10 / vpmovsqw xmm10, xmm11 (high registers)
HIGH_US = [0x62, 0x52, 0x7E, 0x08, 0x14, 0xD3]
HIGH_S = [0x62, 0x52, 0x7E, 0x08, 0x24, 0xDA]
# vpmovusqw [rcx], xmm2 / [rcx+4], xmm2 (disp8 scaled by 4)
# vpmovsqw [rcx-4], xmm2
MEM = [0x62, 0xF2, 0x7E, 0x08, 0x14, 0x11]
MEM4 = [0x62, 0xF2, 0x7E, 0x08, 0x14, 0x51, 0x01]
MEM_S_NEG = [0x62, 0xF2, 0x7E, 0x08, 0x24, 0x51, 0xFF]
MASK64 = (1 << 64) - 1
ALL_ONES = (1 << 128) - 1


def qwords(lo, hi):
    return (lo & MASK64) | (hi & MASK64) << 64


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_US)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vpmovusqw", ("x", 1), ("x", 2), 6, 4))
                row = dec(mod, CASE_S)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovsqw", ("x", 1), ("x", 2)))
                row = dec(mod, HIGH_US)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 10)))
                row = dec(mod, HIGH_S)
                self.assertEqual((row.a, row.b), (("x", 10), ("x", 11)))
                row = dec(mod, MEM)
                self.assertEqual(row.a, ("m", 1, None, 1, 0, False))
                row = dec(mod, MEM4)
                self.assertEqual((row.a, row.size),
                                 (("m", 1, None, 1, 4, False), 7))
                row = dec(mod, MEM_S_NEG)
                self.assertEqual(row.a, ("m", 1, None, 1, -4, False))
                # L'L=01/10 (ymm/zmm source, separate
                # variants), writemask aaa=1 (unsupported),
                # z with aaa=0, EVEX.b=1, pp=66/none/F2,
                # m-mmmm 0F/0F3A, EVEX.vvvv != 1111,
                # EVEX.V'=0, EVEX.W=1, EVEX.R'=0 (source
                # xmm16+), EVEX.X=0 register dest (xmm16+),
                # other opcode, legacy prefix or REX before
                # EVEX, and the VEX form
                for raw in ([0x62, 0xF2, 0x7E, 0x28, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x48, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x09, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x08, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x08, 0x14, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x14, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x08, 0x14, 0xD1],
                            [0x62, 0xF2, 0x76, 0x08, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x00, 0x14, 0xD1],
                            [0x62, 0xF2, 0xFE, 0x08, 0x14, 0xD1],
                            [0x62, 0xE2, 0x7E, 0x08, 0x14, 0xD1],
                            [0x62, 0xA2, 0x7E, 0x08, 0x14, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x15, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x14, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x14, 0xD1],
                            [0xC4, 0xE2, 0x7E, 0x14, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="unsigned"):
                # native: [70000, 42] -> [65535, 42], upper zeroed
                m = run(mod, CASE_US, {1: ALL_ONES, 2: qwords(70000, 42)})
                self.assertEqual(m.xmm[1], 0x002AFFFF)
                self.assertEqual(m.xmm[2], qwords(70000, 42))
                m = run(mod, CASE_US, {1: ALL_ONES, 2: qwords(0, 65535)})
                self.assertEqual(m.xmm[1], 0xFFFF0000)
                m = run(mod, CASE_US, {2: qwords(65536, MASK64)})
                self.assertEqual(m.xmm[1], 0xFFFFFFFF)
            with self.subTest(mod=mod.__name__, op="signed"):
                # native: [40000, -40000], [32767, -32768] and
                # [32768, -32769] all -> [32767, -32768]
                for lo, hi in ((40000, -40000), (32767, -32768),
                               (32768, -32769)):
                    m = run(mod, CASE_S, {1: ALL_ONES, 2: qwords(lo, hi)})
                    self.assertEqual(m.xmm[1], 0x80007FFF)
                m = run(mod, CASE_S, {2: qwords(-1, 0)})
                self.assertEqual(m.xmm[1], 0x0000FFFF)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM4, {2: qwords(70000, 42)}, {1: 0x1000},
                        {0x1000: int.from_bytes(b"\xaa" * 16, "little")})
                self.assertEqual(m.memory.bytes_at(0x1000, 12),
                                 b"\xaa" * 4 + bytes.fromhex("ffff2a00")
                                 + b"\xaa" * 4)
                m = run(mod, MEM_S_NEG, {2: qwords(40000, -40000)},
                        {1: 0x1004},
                        {0x1000: int.from_bytes(b"\xaa" * 16, "little")})
                self.assertEqual(m.memory.bytes_at(0x1000, 8),
                                 bytes.fromhex("ff7f0080") + b"\xaa" * 4)
            with self.subTest(mod=mod.__name__, op="high-and-alias"):
                m = run(mod, HIGH_US, {10: qwords(70000, 42)})
                self.assertEqual(m.xmm[11], 0x002AFFFF)
                m = run(mod, HIGH_S, {11: qwords(40000, -40000)})
                self.assertEqual(m.xmm[10], 0x80007FFF)
                # vpmovusqw xmm1, xmm1: dest aliases source
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x14, 0xC9],
                        {1: qwords(70000, 42)})
                self.assertEqual(m.xmm[1], 0x002AFFFF)


if __name__ == "__main__":
    unittest.main()
