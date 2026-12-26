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


# vpmultishiftqb xmm1, xmm2, xmm3 ; vplzcntd/q xmm1, xmm2
CASES = {'vpmultishiftqb': [0x62, 0xF2, 0xED, 0x08, 0x83, 0xCB],
         'vplzcntd': [0x62, 0xF2, 0x7D, 0x08, 0x44, 0xCA],
         'vplzcntq': [0x62, 0xF2, 0xFD, 0x08, 0x44, 0xCA]}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.size, 6)
                    # L'L != 00 (256/512-bit), z=1, aaa != 0,
                    # b=1 and V' = 0 (xmm16-31) not modelled.
                    for p2 in (0x28, 0x48, 0x88, 0x09, 0x18, 0x00):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, raw[:3] + [p2] + raw[4:])
                    # pp != 66 and map != 0F38 rejected.
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw[:2] + [raw[2] & ~3] + raw[3:])
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, [raw[0], raw[1] & ~3 | 3] + raw[2:])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # SRC1 (vvvv) carried in cc for multishift.
                row = dec(mod, CASES["vpmultishiftqb"])
                self.assertEqual(row.cc, 2)
                self.assertEqual(row.b, ("x", 3))
                # Extended dest/SRC1/source.
                row = dec(mod, [0x62, 0x52, 0xAD, 0x08, 0x83, 0xCB])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.cc, 10)
                self.assertEqual(row.b, ("x", 11))
                row = dec(mod, [0x62, 0x52, 0xFD, 0x08, 0x44, 0xCA])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.b, ("x", 10))
                # W must be 1 for 83; vvvv must be 1111 for 44.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x83, 0xCB])
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x44, 0xCA])

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Hardware-verified vectors: SRC1 bytes are
                # shift counts (low 6 bits), SRC2 qword is data.
                m = run(mod, CASES["vpmultishiftqb"],
                        {2: 0x0807060504030201F0E0D0C0B0A09080,
                         3: 0x000102030405060708090A0B0C0D0E0F})
                self.assertEqual(m.xmm[1],
                                 0x060C183060C08103090B0D0F090B0D0F)
                # Memory source, shift 0/63, dest aliasing SRC2.
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x83, 0x08],
                        {2: 0x3F00000000000000},
                        {0: 0x1000}, {0x1000: 0x8000000000000001})
                self.assertEqual(m.xmm[1], 0x0101010101010101)
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x83, 0xC9],
                        {1: 0x8000000000000001,
                         2: 0x3F00000000000000})
                self.assertEqual(m.xmm[1], 0x0101010101010101)
                # lzcnt: 0x00F00000 -> 8, 0x80000000 -> 0,
                # 1 -> 31, 0 -> 32 (dword); qword 0 -> 64.
                m = run(mod, CASES["vplzcntd"],
                        {2: 0x00000001000000008000000000F00000})
                self.assertEqual(m.xmm[1],
                                 0x0000001F000000200000000000000008)
                m = run(mod, CASES["vplzcntq"],
                        {2: 0x00000000000000000000800000000000})
                self.assertEqual(m.xmm[1],
                                 0x00000000000000400000000000000010)
                # Memory source for lzcntd.
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x44, 0x08],
                        {}, {0: 0x1000},
                        {0x1000: (1 << 128) - 1})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
