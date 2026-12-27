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


# vfmadd132ss xmm3, xmm1, xmm2 (dest = dest*src3 + src2)
CASE = [0xC4, 0xE2, 0x71, 0x99, 0xDA]
UPPER = (0x1122334455667788 << 64) | 0xDEADBEEF00000000

# Native vectors: (dest, addend src2, src3, result low32);
# dest bits 127:32 preserved in every case.
VECTORS = [
    (0x40000000, 0x41200000, 0x40400000, 0x41800000),
    (0x3F800001, 0xBF800002, 0x3F800001, 0x28800000),
    (0x7F800000, 0x3F800000, 0x00000000, 0xFFC00000),
    (0x00000000, 0x3F800000, 0xFF800000, 0xFFC00000),
    (0x7F800001, 0x3F800000, 0x40000000, 0x7FC00001),
    (0x40000000, 0x7F800001, 0x40000000, 0x7FC00001),
    (0x40000000, 0x3F800000, 0x7F800001, 0x7FC00001),
    (0x7FC00011, 0x7FC00022, 0x40000000, 0x7FC00011),
    (0x40000000, 0x7FC00022, 0x7FC00033, 0x7FC00033),
    (0x80000000, 0x80000000, 0x40400000, 0x80000000),
    (0x80000000, 0x00000000, 0x40400000, 0x00000000),
    (0x7F7FFFFF, 0x7F7FFFFF, 0x40000000, 0x7F800000),
    (0x7F800000, 0xFF800000, 0x40000000, 0xFFC00000),
    (0x00000001, 0x00000000, 0x3F000000, 0x00000000),
    (0x3F800000, 0x33800000, 0x3F800000, 0x3F800000),
    (0x3F800001, 0x33800000, 0x3F800000, 0x3F800002),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vfmadd132ss", ("x", 3), ("x", 2),
                                  1, 5, 4))
                # L is ignored (LIG, native)
                row = dec(mod, [0xC4, 0xE2, 0x75, 0x99, 0xDA])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vfmadd132ss", ("x", 3), ("x", 2), 1))
                # vfmadd132ss xmm11, xmm9, xmm10
                row = dec(mod, [0xC4, 0x42, 0x31, 0x99, 0xDA])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 10), 9))
                # Memory src3 is 32-bit, disp8 unscaled
                row = dec(mod, [0xC4, 0xE2, 0x71, 0x99, 0x58, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size, row.width),
                                 ("vfmadd132ss", ("x", 3), "m", 16,
                                  1, 6, 4))
                row = dec(mod, [0xC4, 0xE2, 0x71, 0x99, 0x58, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # pp none/F3/F2 (#UD native), m-mmmm 0F/0F3A/
                # none (#UD native), 2-byte VEX (#UD native),
                # legacy prefix or REX before VEX (#UD native)
                for raw in ([0xC4, 0xE2, 0x70, 0x99, 0xDA],
                            [0xC4, 0xE2, 0x72, 0x99, 0xDA],
                            [0xC4, 0xE2, 0x73, 0x99, 0xDA],
                            [0xC4, 0xE1, 0x71, 0x99, 0xDA],
                            [0xC4, 0xE3, 0x71, 0x99, 0xDA],
                            [0xC4, 0xE0, 0x71, 0x99, 0xDA],
                            [0xC5, 0x71, 0x99, 0xDA],
                            [0x66, 0xC4, 0xE2, 0x71, 0x99, 0xDA],
                            [0x48, 0xC4, 0xE2, 0x71, 0x99, 0xDA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)
                # W=1 (vfmadd132sd), opcode 98 (vfmadd132ps),
                # A9/B9 (213/231 forms) are other instructions,
                # never vfmadd132ss
                for raw in ([0xC4, 0xE2, 0xF1, 0x99, 0xDA],
                            [0xC4, 0xE2, 0x71, 0x98, 0xDA],
                            [0xC4, 0xE2, 0x71, 0xA9, 0xDA],
                            [0xC4, 0xE2, 0x71, 0xB9, 0xDA]):
                    try:
                        self.assertNotEqual(dec(mod, raw).op,
                                            "vfmadd132ss")
                    except mod.EvidenceError:
                        pass

    def test_execute(self):
        for mod in MODS:
            for d, add, s, expect in VECTORS:
                with self.subTest(mod=mod.__name__, d=hex(d)):
                    m = run(mod, CASE,
                            {1: 0xAAAAAAAA00000000 | add,
                             2: 0xCCCCCCCC00000000 | s,
                             3: UPPER | d})
                    self.assertEqual(m.xmm[3], UPPER | expect)
            with self.subTest(mod=mod.__name__, op="mem32"):
                # Only 4 bytes read for src3
                m = run(mod, [0xC4, 0xE2, 0x71, 0x99, 0x58, 0x10],
                        {1: 0x41200000, 3: UPPER | 0x40000000},
                        {0: 0x1000},
                        {0x1010: 0x3333333300000000 | 0x40400000})
                self.assertEqual(m.xmm[3], UPPER | 0x41800000)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x42, 0x31, 0x99, 0xDA],
                        {9: 0x41200000, 10: 0x40400000,
                         11: UPPER | 0x40000000})
                self.assertEqual(m.xmm[11], UPPER | 0x41800000)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                # vfmadd132ss xmm3, xmm3, xmm2: 2*3+2
                m = run(mod, [0xC4, 0xE2, 0x61, 0x99, 0xDA],
                        {2: 0x40400000, 3: UPPER | 0x40000000})
                self.assertEqual(m.xmm[3], UPPER | 0x41000000)
            with self.subTest(mod=mod.__name__, op="alias-src3"):
                # vfmadd132ss xmm3, xmm1, xmm3: 2*2+10
                m = run(mod, [0xC4, 0xE2, 0x71, 0x99, 0xDB],
                        {1: 0x41200000, 3: UPPER | 0x40000000})
                self.assertEqual(m.xmm[3], UPPER | 0x41600000)


if __name__ == "__main__":
    unittest.main()
