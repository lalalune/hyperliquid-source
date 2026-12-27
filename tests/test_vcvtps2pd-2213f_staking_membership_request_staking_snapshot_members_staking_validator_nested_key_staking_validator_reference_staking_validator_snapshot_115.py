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


# vcvtps2pd xmm3, xmm2
CASE = [0xC5, 0xF8, 0x5A, 0xDA]

# Native vectors: 1.5f / -2.25f widen exactly; source
# bits 127:64 ignored, whole dest overwritten.
SRC = (0xFFFFFFFFFFFFFFFF << 64) | 0xC01000003FC00000
EXPECT = (0xC002000000000000 << 64) | 0x3FF8000000000000
SENTINEL = (0xBEEFBEEFBEEFBEEF << 64) | 0xDEADDEADDEADDEAD


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vcvtps2pd", ("x", 3), ("x", 2), 4, 8))
                # 3-byte VEX form, and W=1 ignored natively
                row = dec(mod, [0xC4, 0xE1, 0x78, 0x5A, 0xDA])
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 ("vcvtps2pd", ("x", 3), ("x", 2), 5))
                row = dec(mod, [0xC4, 0xE1, 0xF8, 0x5A, 0xDA])
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 ("vcvtps2pd", ("x", 3), ("x", 2), 5))
                # vcvtps2pd xmm11, xmm9
                row = dec(mod, [0xC4, 0x41, 0x78, 0x5A, 0xD9])
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 9)))
                # Memory source is 64-bit, disp8 unscaled
                row = dec(mod, [0xC5, 0xF8, 0x5A, 0x58, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.size, row.width),
                                 ("vcvtps2pd", ("x", 3), "m", 16, 5, 8))
                row = dec(mod, [0xC5, 0xF8, 0x5A, 0x58, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1 ymm form (out of scope), pp=66/F3/F2 (other
                # conversions), VEX.vvvv != 1111 (#UD), m-mmmm
                # 0F38/0F3A/none (#UD), other opcode, legacy
                # prefix or REX before VEX (#UD), EVEX form
                for raw in ([0xC5, 0xFC, 0x5A, 0xDA],
                            [0xC5, 0xF9, 0x5A, 0xDA],
                            [0xC5, 0xFA, 0x5A, 0xDA],
                            [0xC5, 0xFB, 0x5A, 0xDA],
                            [0xC5, 0xF0, 0x5A, 0xDA],
                            [0xC4, 0xE2, 0x78, 0x5A, 0xDA],
                            [0xC4, 0xE3, 0x78, 0x5A, 0xDA],
                            [0xC4, 0xE0, 0x78, 0x5A, 0xDA],
                            [0xC5, 0xF8, 0x5B, 0xDA],
                            [0x66, 0xC5, 0xF8, 0x5A, 0xDA],
                            [0xF3, 0xC5, 0xF8, 0x5A, 0xDA],
                            [0x48, 0xC5, 0xF8, 0x5A, 0xDA],
                            [0x62, 0xF1, 0x7C, 0x08, 0x5A, 0xDA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                m = run(mod, CASE, {2: SRC, 3: SENTINEL})
                self.assertEqual(m.xmm[3], EXPECT)
                self.assertEqual(m.xmm[2], SRC)
            with self.subTest(mod=mod.__name__, op="nan"):
                # sNaN 0x7f800001 quieted, payload << 29;
                # negative qNaN 0xffc00001 likewise (native)
                m = run(mod, CASE, {2: 0xFFC000017F800001, 3: SENTINEL})
                self.assertEqual(m.xmm[3], (0xFFF8000020000000 << 64)
                                 | 0x7FF8000020000000)
                # Larger sNaN payloads (native)
                m = run(mod, CASE, {2: 0xFFBFFFFF7FA00000, 3: SENTINEL})
                self.assertEqual(m.xmm[3], (0xFFFFFFFFE0000000 << 64)
                                 | 0x7FFC000000000000)
            with self.subTest(mod=mod.__name__, op="inf-zero"):
                m = run(mod, CASE, {2: 0x800000007F800000, 3: SENTINEL})
                self.assertEqual(m.xmm[3], (0x8000000000000000 << 64)
                                 | 0x7FF0000000000000)
            with self.subTest(mod=mod.__name__, op="subnormal"):
                m = run(mod, CASE, {2: 0x807FFFFF00000001, 3: SENTINEL})
                self.assertEqual(m.xmm[3], (0xB80FFFFFC0000000 << 64)
                                 | 0x36A0000000000000)
            with self.subTest(mod=mod.__name__, op="mem64"):
                # Only 8 bytes read: garbage above stays unread
                m = run(mod, [0xC5, 0xF8, 0x5A, 0x58, 0x10],
                        {3: SENTINEL}, {0: 0x1000},
                        {0x1010: (0xAAAAAAAAAAAAAAAA << 64)
                         | 0xC01000003FC00000})
                self.assertEqual(m.xmm[3], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x78, 0x5A, 0xD9],
                        {9: SRC, 11: SENTINEL})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vcvtps2pd xmm2, xmm2
                m = run(mod, [0xC5, 0xF8, 0x5A, 0xD2], {2: SRC})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="w1"):
                m = run(mod, [0xC4, 0xE1, 0xF8, 0x5A, 0xDA],
                        {2: SRC, 3: SENTINEL})
                self.assertEqual(m.xmm[3], EXPECT)


if __name__ == "__main__":
    unittest.main()
