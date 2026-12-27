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


# vmovdqu8 xmm1, xmm2 (load) / vmovdqu8 xmm1, xmm2 (store, dest rm)
LOAD = [0x62, 0xF1, 0x7F, 0x08, 0x6F, 0xCA]
STORE = [0x62, 0xF1, 0x7F, 0x08, 0x7F, 0xD1]
# vmovdqu8 xmm11, xmm10 (load) / vmovdqu8 xmm10, xmm11 (store)
HIGH_LOAD = [0x62, 0x51, 0x7F, 0x08, 0x6F, 0xDA]
HIGH_STORE = [0x62, 0x51, 0x7F, 0x08, 0x7F, 0xDA]
# vmovdqu8 xmm1, [rcx] / [rcx+16] (disp8 scaled by 16) / [rcx-16]
# vmovdqu8 [rcx], xmm2 / [rcx+16], xmm2
MEM_LOAD = [0x62, 0xF1, 0x7F, 0x08, 0x6F, 0x09]
MEM_LOAD16 = [0x62, 0xF1, 0x7F, 0x08, 0x6F, 0x49, 0x01]
MEM_LOAD_NEG = [0x62, 0xF1, 0x7F, 0x08, 0x6F, 0x49, 0xFF]
MEM_STORE = [0x62, 0xF1, 0x7F, 0x08, 0x7F, 0x11]
MEM_STORE16 = [0x62, 0xF1, 0x7F, 0x08, 0x7F, 0x51, 0x01]
# vmovdqu8 xmm1, [r8+r9*2+16] / vmovdqu8 [r8+r9*2+16], xmm2
SIB_LOAD = [0x62, 0x91, 0x7F, 0x08, 0x6F, 0x4C, 0x48, 0x01]
SIB_STORE = [0x62, 0x91, 0x7F, 0x08, 0x7F, 0x54, 0x48, 0x01]
VALUE = int.from_bytes(bytes(range(1, 17)), "little")


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, LOAD)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vmovdqu8", ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, STORE)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vmovdqu8", ("x", 1), ("x", 2)))
                row = dec(mod, HIGH_LOAD)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 10)))
                row = dec(mod, HIGH_STORE)
                self.assertEqual((row.a, row.b), (("x", 10), ("x", 11)))
                row = dec(mod, MEM_LOAD)
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("m", 1, None, 1, 0, False)))
                row = dec(mod, MEM_LOAD16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_LOAD_NEG)
                self.assertEqual(row.b, ("m", 1, None, 1, -16, False))
                row = dec(mod, MEM_STORE16)
                self.assertEqual((row.a, row.b),
                                 (("m", 1, None, 1, 16, False), ("x", 2)))
                row = dec(mod, SIB_LOAD)
                self.assertEqual(row.b, ("m", 8, 9, 2, 16, False))
                row = dec(mod, SIB_STORE)
                self.assertEqual(row.a, ("m", 8, 9, 2, 16, False))
                # L'L=01/10 (ymm/zmm, separate variants),
                # writemask aaa=1 (unsupported), z with
                # aaa=0, EVEX.b=1, pp=none/66/F3, m-mmmm
                # 00/0F38/0F3A, EVEX.vvvv != 1111,
                # EVEX.V'=0, EVEX.W=1 (vmovdqu16),
                # EVEX.R'=0 (reg xmm16+), EVEX.X=0 register
                # r/m (xmm16+), other opcode, legacy prefix
                # or REX before EVEX, and the VEX form
                for raw in ([0x62, 0xF1, 0x7F, 0x28, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x48, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x09, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x88, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x18, 0x6F, 0x09],
                            [0x62, 0xF1, 0x7C, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF0, 0x7F, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF3, 0x7F, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x77, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x00, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFF, 0x08, 0x6F, 0xCA],
                            [0x62, 0xE1, 0x7F, 0x08, 0x6F, 0xCA],
                            [0x62, 0xB1, 0x7F, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x08, 0x70, 0xCA],
                            [0x66, 0x62, 0xF1, 0x7F, 0x08, 0x6F, 0xCA],
                            [0xF2, 0x62, 0xF1, 0x7F, 0x08, 0x6F, 0xCA],
                            [0x48, 0x62, 0xF1, 0x7F, 0x08, 0x6F, 0xCA],
                            [0xC4, 0xE1, 0x7D, 0x6F, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                m = run(mod, LOAD, {1: (1 << 128) - 1, 2: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                self.assertEqual(m.xmm[2], VALUE)
                m = run(mod, STORE, {2: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                m = run(mod, HIGH_LOAD, {10: VALUE})
                self.assertEqual(m.xmm[11], VALUE)
                m = run(mod, HIGH_STORE, {11: VALUE})
                self.assertEqual(m.xmm[10], VALUE)
                # vmovdqu8 xmm1, xmm1: dest aliases source
                m = run(mod, [0x62, 0xF1, 0x7F, 0x08, 0x6F, 0xC9],
                        {1: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM_LOAD16, {}, {1: 0x1000},
                        {0x1000: int.from_bytes(b"\xaa" * 16, "little"),
                         0x1010: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                m = run(mod, MEM_LOAD_NEG, {}, {1: 0x1010},
                        {0x1000: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                m = run(mod, MEM_STORE16, {2: VALUE}, {1: 0x1000},
                        {0x1000: int.from_bytes(b"\xaa" * 16, "little"),
                         0x1010: int.from_bytes(b"\xaa" * 16, "little")})
                self.assertEqual(m.memory.bytes_at(0x1000, 16), b"\xaa" * 16)
                self.assertEqual(m.memory.read(0x1010, 16), VALUE)
                m = run(mod, MEM_STORE, {2: VALUE}, {1: 0x1000},
                        {0x1000: int.from_bytes(b"\xaa" * 16, "little")})
                self.assertEqual(m.memory.read(0x1000, 16), VALUE)
            with self.subTest(mod=mod.__name__, op="sib"):
                m = run(mod, SIB_LOAD, {}, {8: 0x1000, 9: 8},
                        {0x1020: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                m = run(mod, SIB_STORE, {2: VALUE}, {8: 0x1000, 9: 8})
                self.assertEqual(m.memory.read(0x1020, 16), VALUE)


if __name__ == "__main__":
    unittest.main()
