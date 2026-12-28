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



# masked vcvttps2dq xmm1{k2}, xmm3
BASE = [0x62, 0xF1, 0x7E, 0x0A, 0x5B, 0xCB]
BASEZ = [0x62, 0xF1, 0x7E, 0x8A, 0x5B, 0xCB]  # {z}
HIGH = [0x62, 0x51, 0x7E, 0x0F, 0x5B, 0xDC]  # xmm11{k7}, xmm12
ALIAS = [0x62, 0xF1, 0x7E, 0x0A, 0x5B, 0xC9]  # xmm1{k2}, xmm1
ALIASZ = [0x62, 0xF1, 0x7E, 0x8A, 0x5B, 0xC9]  # {z}


def pack(lanes):
    value = 0
    for index, lane in enumerate(lanes):
        value |= lane << (32 * index)
    return value


# Native vectors: lanes [3.9, SNaN, -0.9, 2**31]
# convert to [3, indefinite, 0, indefinite]; NaN,
# infinity, >= 2**31 or < -2**31 gives the signed
# indefinite 0x80000000, -2**31 itself gives
# 0x80000000 as the valid minimum.
SRC = pack((0x4079999A, 0x7F800001, 0xBF666666, 0x4F000000))
WANT = pack((0x00000003, 0x80000000, 0x00000000, 0x80000000))
OLD = pack((0x11111111, 0x22222222, 0x33333333, 0x44444444))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc,
                     row.size, row.width),
                    ("vcvttps2dq", ("x", 1), ("x", 3), 2 << 8, 6, 16))
                row = dec(mod, BASEZ)
                self.assertEqual(row.cc, (2 << 8) | (1 << 11))
                row = dec(mod, [0x62, 0xF1, 0x7E, 0x09, 0x5B, 0xCA])
                self.assertEqual((row.b, row.cc), (("x", 2), 1 << 8))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 12), 7 << 8))
                # unmasked, z without mask, EVEX.b
                # register/memory, L'L != 00, V'=0,
                # vvvv != 1111, pp 66/none/F2, W=1,
                # m-mmmm 00/0F38/0F3A, opcode 5A/5C,
                # U=0, reserved bits, dest/src above
                # xmm15, memory source, legacy/REX
                for raw in ([0x62, 0xF1, 0x7E, 0x08, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7E, 0x88, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7E, 0x1A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7E, 0x2A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7E, 0x4A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7E, 0x6A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7E, 0x02, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x76, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0xFE, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF0, 0x7E, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF3, 0x7E, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x5C, 0xCB],
                            [0x62, 0xF1, 0x7A, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF5, 0x7E, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF9, 0x7E, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xE1, 0x7E, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xB1, 0x7E, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x5B, 0x08],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x5B, 0x48, 0x01],
                            [0x62, 0xF1, 0x7E, 0x1A, 0x5B, 0x08],
                            [0x66, 0x62, 0xF1, 0x7E, 0x0A, 0x5B, 0xCB],
                            [0x48, 0x62, 0xF1, 0x7E, 0x0A, 0x5B, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Default FAKE k = 0xFF: all lanes
                # active over the preset dest.
                m = run(mod, BASE, {3: SRC, 1: OLD})
                self.assertEqual(m.xmm[1], WANT)
                self.assertEqual(m.xmm[3], SRC)
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, BASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1], WANT)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {12: SRC, 11: OLD})
                self.assertEqual(m.xmm[11], WANT)
            with self.subTest(mod=mod.__name__, op="vectors"):
                for src, want in (
                        ((0x4079999A, 0xC079999A, 0xBF666666, 0x4EFFFFFF),
                         (0x00000003, 0xFFFFFFFD, 0x00000000, 0x7FFFFF80)),
                        ((0x4F000000, 0xCF000000, 0xCF000001, 0x4E6E6B28),
                         (0x80000000, 0x80000000, 0x80000000, 0x3B9ACA00)),
                        ((0x7F800000, 0xFF800000, 0x7FC00000, 0x7F800001),
                         (0x80000000, 0x80000000, 0x80000000, 0x80000000)),
                        ((0xFFC00000, 0x00000001, 0x80000001, 0xBFF33333),
                         (0x80000000, 0x00000000, 0x00000000, 0xFFFFFFFF)),
                        ((0x00000000, 0x80000000, 0x47F12060, 0xC2F70000),
                         (0x00000000, 0x00000000, 0x0001E240, 0xFFFFFF85)),
                        ((0x40200000, 0xC0200000, 0x4B800000, 0xCEFFFFFF),
                         (0x00000002, 0xFFFFFFFE, 0x01000000, 0x80000080))):
                    m = run(mod, BASE, {3: pack(src), 1: OLD})
                    self.assertEqual(m.xmm[1], pack(want))
            with self.subTest(mod=mod.__name__, op="mask"):
                for raw, kval, want in (
                        (BASE, 0x05, (3, 0x22222222, 0, 0x44444444)),
                        (BASEZ, 0x05, (3, 0, 0, 0)),
                        (BASE, 0x0A, (0x11111111, 0x80000000, 0x33333333, 0x80000000)),
                        (BASEZ, 0x0A, (0, 0x80000000, 0, 0x80000000)),
                        (BASE, 0, (0x11111111, 0x22222222, 0x33333333, 0x44444444)),
                        (BASEZ, 0, (0, 0, 0, 0)),
                        (BASE, 0xF0, (0x11111111, 0x22222222, 0x33333333, 0x44444444)),
                        (BASE, 0xFFFF, (3, 0x80000000, 0, 0x80000000))):
                    m = run(mod, raw, {3: SRC, 1: OLD}, k={2: kval})
                    self.assertEqual(m.xmm[1], pack(want), (raw, kval))
                src2 = pack((0x7F800000, 0xCF000000, 0xC079999A, 0x4EFFFFFF))
                m = run(mod, BASE, {3: src2, 1: OLD}, k={2: 0x0A})
                self.assertEqual(m.xmm[1], pack(
                    (0x11111111, 0x80000000, 0x33333333, 0x7FFFFF80)))
                m = run(mod, BASEZ, {3: src2, 1: OLD}, k={2: 0x05})
                self.assertEqual(m.xmm[1], pack(
                    (0x80000000, 0, 0xFFFFFFFD, 0)))
                m = run(mod, ALIAS, {1: SRC}, k={2: 0x05})
                self.assertEqual(m.xmm[1], pack(
                    (3, 0x7F800001, 0, 0x4F000000)))
                m = run(mod, ALIASZ, {1: SRC}, k={2: 0x05})
                self.assertEqual(m.xmm[1], pack((3, 0, 0, 0)))
                m = run(mod, HIGH, {12: SRC, 11: OLD}, k={7: 0x0A})
                self.assertEqual(m.xmm[11], pack(
                    (0x11111111, 0x80000000, 0x33333333, 0x80000000)))


if __name__ == "__main__":
    unittest.main()
