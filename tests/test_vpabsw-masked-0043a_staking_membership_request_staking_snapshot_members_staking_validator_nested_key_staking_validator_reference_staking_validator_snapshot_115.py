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
    machine.k = [0xFF] * 8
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


# vpabsw xmm1{k2}, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x7D, 0x8A if z else 0x0A, 0x1D, 0xCB]


HIGH = [0x62, 0x52, 0x7D, 0x0F, 0x1D, 0xCB]  # xmm9{k7}, xmm11
HIGH_Z = [0x62, 0x52, 0x7D, 0x8F, 0x1D, 0xCB]
MEM = [0x62, 0xF2, 0x7D, 0x0A, 0x1D, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF2, 0x7D, 0x8A, 0x1D, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB2, 0x7D, 0x0B, 0x1D, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF2, 0x7D, 0x0A, 0x1D, 0xDB]  # xmm3{k2}, xmm3
ALIAS_Z = [0x62, 0xF2, 0x7D, 0x8A, 0x1D, 0xDB]
W1 = [0x62, 0xF2, 0xFD, 0x0A, 0x1D, 0xCB]  # EVEX.W ignored

def wd(*lanes):
    return sum(v << (16 * i) for i, v in enumerate(lanes))


SRC = wd(0xFFFB, 0x0007, 0x8000, 0x8001, 0x0000, 0xFFFF, 0x3039, 0xCFC7)
OLD = wd(0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD, 0xEEEE, 0xFFFF, 0x1111, 0x2222)
ABS = wd(0x0005, 0x0007, 0x8000, 0x7FFF, 0x0000, 0x0001, 0x3039, 0x3039)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpabsw", ("x", 1), ("x", 3), 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, W1)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpabsw", ("x", 1), ("x", 3), 2 << 12))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                # unmasked, z without mask, EVEX.b
                # (register and memory; no word
                # broadcast), L'L, V'=0, vvvv
                # other than 1111, pp combos,
                # U=0, m-mmmm 00/0F/0F3A, opcodes
                # 1C/1E, dest/src xmm17/19,
                # reserved P0 bit, legacy prefix
                # or REX
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x1D, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x88, 0x1D, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x1D, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x1D, 0x08],
                            [0x62, 0xF2, 0x7D, 0x2A, 0x1D, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x4A, 0x1D, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x6A, 0x1D, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x02, 0x1D, 0xCB],
                            [0x62, 0xF2, 0x75, 0x0A, 0x1D, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x1D, 0xCB],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x1D, 0xCB],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x1D, 0xCB],
                            [0x62, 0xF2, 0x79, 0x0A, 0x1D, 0xCB],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x1D, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x1D, 0xCB],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x1D, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x1C, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x1E, 0xCB],
                            [0x62, 0xE2, 0x7D, 0x0A, 0x1D, 0xCB],
                            [0x62, 0xB2, 0x7D, 0x0A, 0x1D, 0xCB],
                            [0x62, 0xF6, 0x7D, 0x0A, 0x1D, 0xCB],
                            [0x66, 0x62, 0xF2, 0x7D, 0x0A, 0x1D, 0xCB],
                            [0x48, 0x62, 0xF2, 0x7D, 0x0A, 0x1D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: source words
        # -5/7/-2**15/-(2**15-1)/0/-1/12345/
        # -12345, old dest words 0xAAAA/
        # 0xBBBB/0xCCCC/0xDDDD/0xEEEE/0xFFFF/
        # 0x1111/0x2222. Mask bit set takes
        # the absolute value, clear keeps
        # old dest merging or zero zeroing.
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0xFF, ABS),
                        (base(z=1), 0xFF, ABS),
                        (W1, 0xFF, ABS),
                        (base(), 0, OLD),
                        (base(z=1), 0, 0),
                        (base(), 0x55, wd(0x0005, 0xBBBB, 0x8000, 0xDDDD,
                                          0x0000, 0xFFFF, 0x3039, 0x2222)),
                        (base(z=1), 0x55, wd(0x0005, 0, 0x8000, 0,
                                             0x0000, 0, 0x3039, 0)),
                        (base(), 0xAA, wd(0xAAAA, 0x0007, 0xCCCC, 0x7FFF,
                                          0xEEEE, 0x0001, 0x1111, 0x3039)),
                        (base(z=1), 0xAA, wd(0, 0x0007, 0, 0x7FFF,
                                             0, 0x0001, 0, 0x3039)),
                        # mask bits above lane 7 ignored
                        (base(), 0x100, OLD),
                        (base(z=1), 0x100, 0),
                        (base(), 0x1FF, ABS),
                        (base(), 0xFFFF, ABS)):
                    m = run(mod, raw, {1: OLD, 3: SRC}, k={2: mask})
                    self.assertEqual(m.xmm[1], want, (raw, mask))
                m = run(mod, HIGH, {9: OLD, 11: SRC}, k={7: 0xAA})
                self.assertEqual(m.xmm[9], wd(0xAAAA, 0x0007, 0xCCCC, 0x7FFF,
                                              0xEEEE, 0x0001, 0x1111, 0x3039))
                m = run(mod, HIGH_Z, {9: OLD, 11: SRC}, k={7: 0xAA})
                self.assertEqual(m.xmm[9], wd(0, 0x0007, 0, 0x7FFF,
                                              0, 0x0001, 0, 0x3039))
                # mem128 source (native [rax]=SRC)
                m = run(mod, MEM, {1: OLD}, regs={0: 0x1000},
                        mem={0x1000: SRC}, k={2: 0x3C})
                self.assertEqual(m.xmm[1], wd(0xAAAA, 0xBBBB, 0x8000, 0x7FFF,
                                              0x0000, 0x0001, 0x1111, 0x2222))
                m = run(mod, MEM16, {1: OLD}, regs={0: 0x1000},
                        mem={0x1010: SRC}, k={2: 0x3C})
                self.assertEqual(m.xmm[1], wd(0, 0, 0x8000, 0x7FFF,
                                              0x0000, 0x0001, 0, 0))
                # alias dest = source
                m = run(mod, ALIAS, {3: SRC}, k={2: 0xFF})
                self.assertEqual(m.xmm[3], ABS)
                m = run(mod, ALIAS, {3: SRC}, k={2: 0x55})
                self.assertEqual(m.xmm[3], wd(0x0005, 0x0007, 0x8000, 0x8001,
                                              0x0000, 0xFFFF, 0x3039, 0xCFC7))
                m = run(mod, ALIAS_Z, {3: SRC}, k={2: 0x55})
                self.assertEqual(m.xmm[3], wd(0x0005, 0, 0x8000, 0,
                                              0x0000, 0, 0x3039, 0))


if __name__ == "__main__":
    unittest.main()
