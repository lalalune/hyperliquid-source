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
    machine.k = [0xFFFF] * 8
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


# vreducesd xmm1{k2}, xmm2, [rax], imm8 (mem64 second source)
def enc(imm, z=0):
    return [0x62, 0xF3, 0xED, 0x8A if z else 0x0A, 0x57, 0x08, imm]
SS = enc(1)
SS_Z16 = [0x62, 0xF3, 0xED, 0x8A, 0x57, 0x48, 0x02, 6]
SSNEG = [0x62, 0xF3, 0xED, 0x0A, 0x57, 0x48, 0xFE, 3]
SS_SIB = [0x62, 0x33, 0xAD, 0x0F, 0x57, 0x0C, 0x01, 9]
SS_LL1 = [0x62, 0xF3, 0xED, 0x2A, 0x57, 0x08, 5]
SS_LL2 = [0x62, 0xF3, 0xED, 0x4A, 0x57, 0x08, 5]
SS_ALIAS = [0x62, 0xF3, 0xF5, 0x0A, 0x57, 0x08, 1]

SRC1 = 0xAAAAAAAAAAAAAAAA2222222211111111
DEST = 0xDDDDDDDDDDDDDDDD111111110D15EA5E


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, SS)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vreducesd", ("x", 1), ("m", 0, None, 1, 0, False),
                                  2 | 1 << 4 | 2 << 12, 7, 8))
                self.assertEqual(dec(mod, enc(1, z=1)).cc, 2 | 1 << 4 | 2 << 12 | 1 << 15)
                self.assertEqual(dec(mod, SS_LL1).op, "vreducesd")
                self.assertEqual(dec(mod, SS_LL2).op, "vreducesd")
                row = dec(mod, SS_Z16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 8))
                self.assertEqual(dec(mod, SSNEG).b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SS_SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("m", 1, 8, 1, 0, False),
                                  10 | 9 << 4 | 7 << 12))
                for raw in ([0x62, 0xF3, 0xED, 0x0A, 0x57, 0xCB, 5],
                            [0x62, 0xF3, 0xED, 0x08, 0x57, 0x08, 5],
                            [0x62, 0xF3, 0xED, 0x88, 0x57, 0x08, 5],
                            [0x62, 0xF3, 0xED, 0x6A, 0x57, 0x08, 5],
                            [0x62, 0xF3, 0xED, 0x1A, 0x57, 0x08, 5],
                            [0x62, 0xF3, 0xEC, 0x0A, 0x57, 0x08, 5],
                            [0x62, 0xF3, 0xEE, 0x0A, 0x57, 0x08, 5],
                            [0x62, 0xF3, 0xEF, 0x0A, 0x57, 0x08, 5],
                            [0x62, 0xF3, 0xE9, 0x0A, 0x57, 0x08, 5],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x57, 0x08, 5],
                            [0x62, 0xF1, 0xED, 0x0A, 0x57, 0x08, 5],
                            [0x62, 0xF2, 0xED, 0x0A, 0x57, 0x08, 5],
                            [0x62, 0xF0, 0xED, 0x0A, 0x57, 0x08, 5],
                            [0x62, 0xF7, 0xED, 0x0A, 0x57, 0x08, 5],
                            [0x62, 0xF3, 0xED, 0x0A, 0x56, 0x08, 5],
                            [0x62, 0xE3, 0xED, 0x0A, 0x57, 0x08, 5],
                            [0x62, 0xF3, 0xED, 0x02, 0x57, 0x08, 5],
                            [0x66, 0x62, 0xF3, 0xED, 0x0A, 0x57, 0x08, 5],
                            [0x48, 0x62, 0xF3, 0xED, 0x0A, 0x57, 0x08, 5]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3, 0xFE, 0xFF):
                    for z in (0, 1):
                        m = run(mod, enc(1, z), {1: DEST, 2: SRC1}, {0: 0x1000},
                                {0x1000: 0x4008000000000000}, k={2: mask})
                        if mask & 1:
                            want = (SRC1 & ~0xFFFFFFFFFFFFFFFF) | 0x8000000000000000
                        elif z:
                            want = SRC1 & ~0xFFFFFFFFFFFFFFFF
                        else:
                            want = (SRC1 & ~0xFFFFFFFFFFFFFFFF) | 0x111111110D15EA5E
                        self.assertEqual(m.xmm[1], want, (mask, z))
                m = run(mod, enc(12), {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x1000: 0x7FF0000000001234}, k={2: 0})
                self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFFFFFFFFFF) | 0x111111110D15EA5E)
                m = run(mod, SS_Z16, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x1010: 0x4008000000000000}, k={2: 1})
                self.assertEqual(m.xmm[1], SRC1 & ~0xFFFFFFFFFFFFFFFF)
                m = run(mod, SSNEG, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x0FF0: 0x4008000000000000}, k={2: 1})
                self.assertEqual(m.xmm[1], SRC1 & ~0xFFFFFFFFFFFFFFFF)
                m = run(mod, SS_SIB, {9: DEST, 10: SRC1}, {1: 0x1000, 8: 0x10},
                        {0x1010: 0x4008000000000000}, k={7: 1})
                self.assertEqual(m.xmm[9], (SRC1 & ~0xFFFFFFFFFFFFFFFF) | 0x8000000000000000)
                m = run(mod, SS_ALIAS, {1: SRC1}, {0: 0x1000},
                        {0x1000: 0x4008000000000000}, k={2: 1})
                self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFFFFFFFFFF) | 0x8000000000000000)
                for b, imm, lane in ((0x4008000000000000, 0, 0x0), (0x4008000000000000, 1, 0x8000000000000000), (0x4008000000000000, 2, 0x0), (0x4008000000000000, 9, 0x8000000000000000), (0x3ff4000000000000, 0, 0x3fd0000000000000), (0x3ff4000000000000, 2, 0xbfe8000000000000), (0x3ffc000000000000, 0, 0xbfd0000000000000), (0x3ffc000000000000, 1, 0x3fe8000000000000), (0xc004000000000000, 0, 0xbfe0000000000000), (0xc004000000000000, 3, 0xbfe0000000000000), (0x405900cccccccccd, 0, 0x3f8999999999a000), (0x405900cccccccccd, 1, 0x3f8999999999a000), (0x7ff0000000000001, 0, 0x7ff8000000000001), (0xfff0000000000001, 9, 0xfff8000000000001), (0x7ff0000000000000, 1, 0x0), (0xfff0000000000000, 1, 0x0), (0x0, 1, 0x8000000000000000), (0x8000000000000000, 1, 0x8000000000000000), (0x3fb999999999999a, 2, 0xbfeccccccccccccc), (0x43e0000000000001, 1, 0x8000000000000000)):
                    m = run(mod, enc(imm), {1: DEST, 2: SRC1}, {0: 0x1000},
                            {0x1000: b}, k={2: 1})
                    self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFFFFFFFFFF) | lane,
                                     (hex(b), imm))


if __name__ == "__main__":
    unittest.main()
