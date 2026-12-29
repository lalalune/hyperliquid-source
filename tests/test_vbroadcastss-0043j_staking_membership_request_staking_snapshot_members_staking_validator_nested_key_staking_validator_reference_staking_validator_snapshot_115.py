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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0] * 8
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


# vbroadcastss xmm1, xmm2 / xmm9, xmm10 / xmm15, xmm0
REG = [0x62, 0xF2, 0x7D, 0x08, 0x18, 0xCA]
HIGH = [0x62, 0x52, 0x7D, 0x08, 0x18, 0xCA]
TOP = [0x62, 0x72, 0x7D, 0x08, 0x18, 0xF8]
# vbroadcastss xmm1, [rcx] / [rcx+16] (disp8 scaled by 4) / [rcx+r8]
MEM = [0x62, 0xF2, 0x7D, 0x08, 0x18, 0x09]
MEM16 = [0x62, 0xF2, 0x7D, 0x08, 0x18, 0x49, 0x04]
SIB = [0x62, 0xB2, 0x7D, 0x08, 0x18, 0x0C, 0x01]


def lanes(value):
    return value | (value << 32) | (value << 64) | (value << 96)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, REG)
                self.assertEqual(
                    (row.op, row.a, row.b, row.size, row.width),
                    ("vbroadcastss", ("x", 1), ("x", 2), 6, 4))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 9), ("x", 10)))
                row = dec(mod, TOP)
                self.assertEqual((row.a, row.b), (("x", 15), ("x", 0)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("m", 1, None, 1, 0, False)))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (ymm/zmm unsupported), L'L=11,
                # writemask aaa=1 (unsupported), z aaa=0,
                # EVEX.b (register and memory source),
                # EVEX.W=1, pp none/F3/F2, m-mmmm 0F/0F3A,
                # vvvv != 1111, V'=0, R'=0 (dest xmm16+),
                # X=0 with mod=3 (source xmm16+), opcode
                # 19 at 128 bits, legacy/REX prefix before
                # EVEX, VEX form.
                for raw in ([0x62, 0xF2, 0x7D, 0x28, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x48, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x68, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x09, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x88, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x18, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x18, 0x18, 0x09],
                            [0x62, 0xF2, 0xFD, 0x08, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x08, 0x18, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x18, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x08, 0x18, 0xCA],
                            [0x62, 0xF2, 0x75, 0x08, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x00, 0x18, 0xCA],
                            [0x62, 0xE2, 0x7D, 0x08, 0x18, 0xCA],
                            [0x62, 0xB2, 0x7D, 0x08, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x19, 0x09],
                            [0x66, 0x62, 0xF2, 0x7D, 0x08, 0x18, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7D, 0x08, 0x18, 0xCA],
                            [0xC4, 0xE2, 0x79, 0x18, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # upper source bits ignored (native vector)
                src = (0x1111111122222222 << 64) | 0x333333333F800000
                m = run(mod, REG, {1: (1 << 128) - 1, 2: src})
                self.assertEqual(m.xmm[1], lanes(0x3F800000))
                self.assertEqual(m.xmm[2], src)
                m = run(mod, HIGH, {10: 0xDEADBEEF})
                self.assertEqual(m.xmm[9], lanes(0xDEADBEEF))
                m = run(mod, TOP, {0: 0})
                self.assertEqual(m.xmm[15], 0)
                # memory source (native vector), disp8*4
                m = run(mod, MEM, {}, {1: 0x1000},
                        {0x1000: 0xDEADBEEF})
                self.assertEqual(m.xmm[1], lanes(0xDEADBEEF))
                m = run(mod, MEM16, {}, {1: 0x1000},
                        {0x1000: 0x11111111, 0x1010: 0x0BADF00D})
                self.assertEqual(m.xmm[1], lanes(0x0BADF00D))
                # dest aliases source: vbroadcastss xmm1, xmm1
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x18, 0xC9],
                        {1: 0xAAAAAAAAAAAAAAAA7FC00001})
                self.assertEqual(m.xmm[1], lanes(0x7FC00001))


if __name__ == "__main__":
    unittest.main()
