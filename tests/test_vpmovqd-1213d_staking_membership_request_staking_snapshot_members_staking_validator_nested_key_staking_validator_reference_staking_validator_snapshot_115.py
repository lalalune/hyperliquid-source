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



BASE = [0x62, 0xF2, 0x7E, 0x08, 0x35, 0xD9]  # vpmovqd xmm1, xmm3
HIGH = [0x62, 0x52, 0x7E, 0x08, 0x35, 0xE3]  # xmm11, xmm12
ALIAS = [0x62, 0xF2, 0x7E, 0x08, 0x35, 0xC9]  # xmm1, xmm1

# src qword pairs (low, high)
SETS = [
    (0x0123456789ABCDEF, 0xFEDCBA9876543210),
    (0, 0),
    (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF),
    (1, 0x100000000),
    (0xFFFFFFFF00000000, 0x00000000FFFFFFFF),
    (0x8000000000000001, 0x7FFFFFFFFFFFFFFF),
    (0xDEADBEEFCAFEBABE, 0x1234567809ABCDEF),
    (0x00000000DEADBEEF, 0xFFFFFFFF00000001),
]

# (set index, dest), native
CASES = [
    (0, 0x00000000000000007654321089ABCDEF),
    (1, 0x00000000000000000000000000000000),
    (2, 0x0000000000000000FFFFFFFFFFFFFFFF),
    (3, 0x00000000000000000000000000000001),
    (4, 0x0000000000000000FFFFFFFF00000000),
    (5, 0x0000000000000000FFFFFFFF00000001),
    (6, 0x000000000000000009ABCDEFCAFEBABE),
    (7, 0x000000000000000000000001DEADBEEF),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vpmovqd", ("x", 1), ("x", 3), 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 12)))
                # masked/z, L'L=01/10/11, W=1, pp
                # 66/none/F2, m-mmmm 0F/0F3A/00,
                # opcode 34/32/36, dest/src above
                # xmm15, EVEX.b, vvvv, V'=0, U=0,
                # memory dest, legacy prefix/REX
                for raw in ([0x62, 0xF2, 0x7E, 0x09, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x89, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x88, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x28, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x48, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x68, 0x35, 0xD9],
                            [0x62, 0xF2, 0xFE, 0x08, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7D, 0x08, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7C, 0x08, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7F, 0x08, 0x35, 0xD9],
                            [0x62, 0xF1, 0x7E, 0x08, 0x35, 0xD9],
                            [0x62, 0xF3, 0x7E, 0x08, 0x35, 0xD9],
                            [0x62, 0xF0, 0x7E, 0x08, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x08, 0x34, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x08, 0x32, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x08, 0x36, 0xD9],
                            [0x62, 0xB2, 0x7E, 0x08, 0x35, 0xD9],
                            [0x62, 0xE2, 0x7E, 0x08, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x18, 0x35, 0xD9],
                            [0x62, 0xF2, 0x76, 0x08, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x00, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7A, 0x08, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x08, 0x35, 0x19],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x35, 0xD9],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x35, 0xD9],
                            [0xF3, 0x62, 0xF2, 0x7E, 0x08, 0x35, 0xD9]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for si, want in CASES:
                    lo, hi = SETS[si]
                    m = run(mod, BASE,
                            {3: lo | (hi << 64), 1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], want, si)
                lo, hi = SETS[6]
                want6 = [w for s, w in CASES if s == 6][0]
                m = run(mod, HIGH, {12: lo | (hi << 64)})
                self.assertEqual(m.xmm[11], want6)
                # dest aliasing src: source read
                # before dest written
                m = run(mod, ALIAS, {1: lo | (hi << 64)})
                self.assertEqual(m.xmm[1], want6)


if __name__ == "__main__":
    unittest.main()
