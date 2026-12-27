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


VAL = 0x1122334455667788
OLD = 0xAABBCCDDEEFF0011
DIRTY = VAL | OLD << 64


def pack(lo, hi):
    return lo | hi << 64


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # cc=0: vmovq xmm1, rax (66.0F.W1 6E, C4 only)
                row = dec(mod, [0xC4, 0xE1, 0xF9, 0x6E, 0xC8])
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vmovq", ("x", 1), ("r", 0), 0, 5))
                # vmovq xmm9, r11 (VEX.R dest, VEX.B source)
                row = dec(mod, [0xC4, 0x41, 0xF9, 0x6E, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("r", 11), 0))
                # vmovq xmm1, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC4, 0xE1, 0xF9, 0x6E, 0x48, 0x10])
                self.assertEqual((row.a, row.b[0], row.b[4], row.cc),
                                 (("x", 1), "m", 16, 0))
                # cc=1: vmovq rax, xmm1 (66.0F.W1 7E)
                row = dec(mod, [0xC4, 0xE1, 0xF9, 0x7E, 0xC8])
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vmovq", ("r", 0), ("x", 1), 1, 5))
                # vmovq r11, xmm9
                row = dec(mod, [0xC4, 0x41, 0xF9, 0x7E, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("r", 11), ("x", 9), 1))
                # vmovq [rax+16], xmm1 and [rax-16], xmm1
                row = dec(mod, [0xC4, 0xE1, 0xF9, 0x7E, 0x48, 0x10])
                self.assertEqual((row.a[0], row.a[4], row.b, row.cc),
                                 ("m", 16, ("x", 1), 1))
                row = dec(mod, [0xC4, 0xE1, 0xF9, 0x7E, 0x48, 0xF0])
                self.assertEqual((row.a[0], row.a[4]), ("m", -16))
                # cc=2: vmovq xmm1, xmm2 (F3.0F.WIG 7E, C5 form)
                row = dec(mod, [0xC5, 0xFA, 0x7E, 0xCA])
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vmovq", ("x", 1), ("x", 2), 2, 4))
                # vmovq xmm9, xmm11 (C4 W=0) and W=1 ignored (WIG)
                row = dec(mod, [0xC4, 0x41, 0x7A, 0x7E, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 2))
                row = dec(mod, [0xC4, 0xE1, 0xFA, 0x7E, 0xCA])
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 1), ("x", 2), 2, 5))
                # vmovq xmm1, [rax+16] / [rax-16] (F3 form)
                row = dec(mod, [0xC5, 0xFA, 0x7E, 0x48, 0x10])
                self.assertEqual((row.a, row.b[0], row.b[4], row.cc),
                                 (("x", 1), "m", 16, 2))
                row = dec(mod, [0xC5, 0xFA, 0x7E, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # cc=3: vmovq [rax+16], xmm1 (66.0F.WIG D6, C5)
                row = dec(mod, [0xC5, 0xF9, 0xD6, 0x48, 0x10])
                self.assertEqual((row.op, row.a[0], row.a[4], row.b,
                                  row.cc, row.size),
                                 ("vmovq", "m", 16, ("x", 1), 3, 5))
                # D6 C4 form W=1 ignored (WIG); D6 register
                # form vmovq xmm2, xmm0 (mod=3, native)
                row = dec(mod, [0xC4, 0xE1, 0xF9, 0xD6, 0x48, 0x10])
                self.assertEqual((row.a[0], row.b, row.cc, row.size),
                                 ("m", ("x", 1), 3, 6))
                row = dec(mod, [0xC5, 0xF9, 0xD6, 0xC2])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 2), ("x", 0), 3))
                # Rejected: L=1 and VEX.vvvv != 1111 in every
                # form (native #UD), the W=0 66 6E/7E vmovd
                # encodings (C5 and C4), pp none/F2, F3 6E,
                # F3 D6, m-mmmm 0F38, legacy 66/F3 prefix or
                # REX before VEX, and the EVEX form.
                for raw in ([0xC4, 0xE1, 0xFD, 0x6E, 0xC8],
                            [0xC4, 0xE1, 0xFD, 0x7E, 0xC8],
                            [0xC5, 0xFE, 0x7E, 0xCA],
                            [0xC5, 0xFD, 0xD6, 0x48, 0x10],
                            [0xC4, 0xE1, 0xE9, 0x6E, 0xC8],
                            [0xC4, 0xE1, 0xE9, 0x7E, 0xC8],
                            [0xC5, 0xEA, 0x7E, 0xCA],
                            [0xC5, 0xE9, 0xD6, 0x48, 0x10],
                            [0xC5, 0xF9, 0x6E, 0xC8],
                            [0xC5, 0xF9, 0x7E, 0xC8],
                            [0xC4, 0xE1, 0x79, 0x6E, 0xC8],
                            [0xC4, 0xE1, 0x79, 0x7E, 0xC8],
                            [0xC5, 0xF8, 0x7E, 0xCA],
                            [0xC5, 0xFB, 0x7E, 0xCA],
                            [0xC5, 0xFA, 0x6E, 0xC8],
                            [0xC5, 0xFA, 0xD6, 0x48, 0x10],
                            [0xC4, 0xE2, 0xF9, 0x6E, 0xC8],
                            [0x66, 0xC5, 0xFA, 0x7E, 0xCA],
                            [0xF3, 0xC5, 0xFA, 0x7E, 0xCA],
                            [0x48, 0xC5, 0xFA, 0x7E, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x08, 0x6E, 0xC8]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="66-6e-gpr"):
                # Upper 64 bits zeroed over a dirty preset,
                # not preserved (native vector).
                m = run(mod, [0xC4, 0xE1, 0xF9, 0x6E, 0xC8],
                        {1: pack(0xDEADBEEF, OLD)}, {0: VAL})
                self.assertEqual(m.xmm[1], VAL)
                self.assertEqual(m.regs[0], VAL)
            with self.subTest(mod=mod.__name__, op="66-6e-mem"):
                m = run(mod, [0xC4, 0xE1, 0xF9, 0x6E, 0x48, 0x10],
                        {1: pack(0, OLD)}, {0: 0x1000},
                        {0x1010: pack(VAL, 0xFEEDFACE12345678)})
                self.assertEqual(m.xmm[1], VAL)
            with self.subTest(mod=mod.__name__, op="66-6e-high"):
                m = run(mod, [0xC4, 0x41, 0xF9, 0x6E, 0xCB],
                        {9: pack(0, OLD)}, {11: VAL})
                self.assertEqual(m.xmm[9], VAL)
            with self.subTest(mod=mod.__name__, op="66-7e-gpr"):
                # Only the source low qword is written; the
                # source upper qword is ignored.
                m = run(mod, [0xC4, 0xE1, 0xF9, 0x7E, 0xC8],
                        {1: DIRTY}, {0: 0x9999999999999999})
                self.assertEqual(m.regs[0], VAL)
                self.assertEqual(m.xmm[1], DIRTY)
            with self.subTest(mod=mod.__name__, op="66-7e-mem"):
                # Exactly 8 bytes written, neighbour untouched.
                m = run(mod, [0xC4, 0xE1, 0xF9, 0x7E, 0x48, 0x10],
                        {1: DIRTY}, {0: 0x1000},
                        {0x1010: pack(0x1111111111111111,
                                      0x2222222222222222)})
                self.assertEqual(m.memory.read(0x1010, 8), VAL)
                self.assertEqual(m.memory.read(0x1018, 8),
                                 0x2222222222222222)
            with self.subTest(mod=mod.__name__, op="66-7e-negdisp"):
                m = run(mod, [0xC4, 0xE1, 0xF9, 0x7E, 0x48, 0xF0],
                        {1: DIRTY}, {0: 0x1000},
                        {0x0FF0: pack(0x1111111111111111,
                                      0x2222222222222222)})
                self.assertEqual(m.memory.read(0x0FF0, 8), VAL)
                self.assertEqual(m.memory.read(0x0FF8, 8),
                                 0x2222222222222222)
            with self.subTest(mod=mod.__name__, op="f3-7e-xmm"):
                # Source low qword only, dest upper zeroed
                # over a dirty preset (native vector).
                m = run(mod, [0xC5, 0xFA, 0x7E, 0xCA],
                        {1: pack(0, OLD), 2: DIRTY})
                self.assertEqual(m.xmm[1], VAL)
                self.assertEqual(m.xmm[2], DIRTY)
            with self.subTest(mod=mod.__name__, op="f3-7e-w1"):
                m = run(mod, [0xC4, 0xE1, 0xFA, 0x7E, 0xCA],
                        {1: pack(0, OLD), 2: DIRTY})
                self.assertEqual(m.xmm[1], VAL)
            with self.subTest(mod=mod.__name__, op="f3-7e-mem"):
                m = run(mod, [0xC5, 0xFA, 0x7E, 0x48, 0x10],
                        {1: pack(0, OLD)}, {0: 0x1000},
                        {0x1010: pack(VAL, 0xFEEDFACE12345678)})
                self.assertEqual(m.xmm[1], VAL)
            with self.subTest(mod=mod.__name__, op="f3-7e-alias"):
                # vmovq xmm1, xmm1: upper still zeroed.
                m = run(mod, [0xC5, 0xFA, 0x7E, 0xC9], {1: DIRTY})
                self.assertEqual(m.xmm[1], VAL)
            with self.subTest(mod=mod.__name__, op="d6-mem"):
                m = run(mod, [0xC5, 0xF9, 0xD6, 0x48, 0x10],
                        {1: DIRTY}, {0: 0x1000},
                        {0x1010: pack(0x1111111111111111,
                                      0x2222222222222222)})
                self.assertEqual(m.memory.read(0x1010, 8), VAL)
                self.assertEqual(m.memory.read(0x1018, 8),
                                 0x2222222222222222)
            with self.subTest(mod=mod.__name__, op="d6-reg"):
                # vmovq xmm2, xmm0 (D6 mod=3): dest upper
                # zeroed over a dirty preset (native).
                m = run(mod, [0xC5, 0xF9, 0xD6, 0xC2],
                        {0: DIRTY, 2: pack(0, OLD)})
                self.assertEqual(m.xmm[2], VAL)
                self.assertEqual(m.xmm[0], DIRTY)

if __name__ == "__main__":
    unittest.main()
