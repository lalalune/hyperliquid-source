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


# vmovdqu64 xmm1, xmm2 (load) / vmovdqu64 xmm1, xmm2 (store)
LOAD = [0x62, 0xF1, 0xFE, 0x08, 0x6F, 0xCA]
STORE = [0x62, 0xF1, 0xFE, 0x08, 0x7F, 0xD1]
# vmovdqu64 xmm11, xmm10 load and store (high registers)
HIGH_LOAD = [0x62, 0x51, 0xFE, 0x08, 0x6F, 0xDA]
HIGH_STORE = [0x62, 0x51, 0xFE, 0x08, 0x7F, 0xD3]
# vmovdqu64 xmm1, [rcx] and vmovdqu64 [rcx+16], xmm1
# (disp8=1 scaled by 16)
MEM_LOAD = [0x62, 0xF1, 0xFE, 0x08, 0x6F, 0x09]
MEM_STORE = [0x62, 0xF1, 0xFE, 0x08, 0x7F, 0x49, 0x01]
# vmovdqu64 xmm1, [rcx+rax*2] / vmovdqu64 [rcx+rax*2], xmm1 (SIB)
SIB_LOAD = [0x62, 0xF1, 0xFE, 0x08, 0x6F, 0x0C, 0x41]
SIB_STORE = [0x62, 0xF1, 0xFE, 0x08, 0x7F, 0x0C, 0x41]
# vmovdqu64 xmm1, [rcx+r8] (EVEX.X extends the SIB index)
SIB_EXT = [0x62, 0xB1, 0xFE, 0x08, 0x6F, 0x0C, 0x01]
# vmovdqu64 xmm1, [r9] (EVEX.B extends the base)
BASE_EXT = [0x62, 0xD1, 0xFE, 0x08, 0x6F, 0x09]
# vmovdqu64 xmm1, [rip+0x100]
RIP = [0x62, 0xF1, 0xFE, 0x08, 0x6F, 0x0D, 0x00, 0x01, 0x00, 0x00]

VALUE = int.from_bytes(bytes(range(1, 17)), "little")


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, LOAD)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vmovdqu64", ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, STORE)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vmovdqu64", ("x", 1), ("x", 2)))
                row = dec(mod, HIGH_LOAD)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 10)))
                row = dec(mod, HIGH_STORE)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 10)))
                row = dec(mod, MEM_LOAD)
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("m", 1, None, 1, 0, False)))
                row = dec(mod, MEM_STORE)
                self.assertEqual((row.a, row.b, row.size),
                                 (("m", 1, None, 1, 16, False), ("x", 1), 7))
                row = dec(mod, SIB_LOAD)
                self.assertEqual(row.b, ("m", 1, 0, 2, 0, False))
                row = dec(mod, SIB_STORE)
                self.assertEqual(row.a, ("m", 1, 0, 2, 0, False))
                row = dec(mod, SIB_EXT)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                row = dec(mod, BASE_EXT)
                self.assertEqual(row.b, ("m", 9, None, 1, 0, False))
                row = dec(mod, RIP)
                self.assertEqual(row.b, ("m", None, None, 1, 0x10A, False))
                # L'L=01/10/11, writemask aaa=1, z with aaa=0,
                # EVEX.b (register and memory), EVEX.V'=0,
                # pp none/66/F2, EVEX.W=0, m-mmmm 0F38/0F3A/00,
                # EVEX.vvvv != 1111, EVEX.R'=0 (xmm20),
                # EVEX.X=0 with a register r/m (xmm20), other
                # opcode, legacy prefix or REX before EVEX,
                # VEX form: all rejected here (native #UD for
                # pp=none, m-mmmm, EVEX.vvvv, EVEX.V', z,
                # EVEX.b, L'L=11 and legacy/REX; the rest are
                # other valid variants, unmodelled)
                for raw in ([0x62, 0xF1, 0xFE, 0x28, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFE, 0x48, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFE, 0x68, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFE, 0x09, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFE, 0x88, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFE, 0x18, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFE, 0x18, 0x6F, 0x09],
                            [0x62, 0xF1, 0xFE, 0x00, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xFF, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF2, 0xFE, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF3, 0xFE, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF0, 0xFE, 0x08, 0x6F, 0xCA],
                            [0x62, 0xF1, 0xF6, 0x08, 0x6F, 0xCA],
                            [0x62, 0xE1, 0xFE, 0x08, 0x6F, 0xE2],
                            [0x62, 0xB1, 0xFE, 0x08, 0x6F, 0xCC],
                            [0x62, 0xF1, 0xFE, 0x08, 0x6E, 0xCA],
                            [0x66, 0x62, 0xF1, 0xFE, 0x08, 0x6F, 0xCA],
                            [0x48, 0x62, 0xF1, 0xFE, 0x08, 0x6F, 0xCA],
                            [0xC4, 0xE1, 0xFD, 0x6F, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="register"):
                # Native: the full 128 bits move unchanged.
                m = run(mod, LOAD, {1: (1 << 128) - 1, 2: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                self.assertEqual(m.xmm[2], VALUE)
                m = run(mod, STORE, {1: (1 << 128) - 1, 2: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                m = run(mod, HIGH_LOAD, {10: VALUE})
                self.assertEqual(m.xmm[11], VALUE)
                m = run(mod, HIGH_STORE, {10: VALUE})
                self.assertEqual(m.xmm[11], VALUE)
                # dest aliases source, both directions
                m = run(mod, [0x62, 0xF1, 0xFE, 0x08, 0x6F, 0xC9],
                        {1: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                m = run(mod, [0x62, 0xF1, 0xFE, 0x08, 0x7F, 0xC9],
                        {1: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
            with self.subTest(mod=mod.__name__, op="memory"):
                preset = int.from_bytes(b"\xaa" * 16, "little")
                m = run(mod, MEM_LOAD, {1: (1 << 128) - 1}, {1: 0x1000},
                        {0x1000: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                m = run(mod, MEM_STORE, {1: VALUE}, {1: 0x1000},
                        {0x1000: preset, 0x1010: preset})
                self.assertEqual(m.memory.bytes_at(0x1000, 16), b"\xaa" * 16)
                self.assertEqual(m.memory.bytes_at(0x1010, 16),
                                 bytes(range(1, 17)))
                m = run(mod, SIB_LOAD, {}, {1: 0x1000, 0: 8},
                        {0x1010: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                m = run(mod, SIB_STORE, {1: VALUE}, {1: 0x1000, 0: 8},
                        {0x1010: preset})
                self.assertEqual(m.memory.bytes_at(0x1010, 16),
                                 bytes(range(1, 17)))
                m = run(mod, SIB_EXT, {}, {1: 0x1000, 8: 0x20},
                        {0x1020: VALUE})
                self.assertEqual(m.xmm[1], VALUE)
                m = run(mod, BASE_EXT, {}, {9: 0x1000}, {0x1000: VALUE})
                self.assertEqual(m.xmm[1], VALUE)


if __name__ == "__main__":
    unittest.main()
