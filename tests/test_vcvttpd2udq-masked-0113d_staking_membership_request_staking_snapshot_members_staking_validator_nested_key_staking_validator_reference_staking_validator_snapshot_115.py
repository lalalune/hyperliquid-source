import pathlib
import struct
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


# vcvttpd2udq xmm1{k2}, xmm2 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0xFC, 0x8A if z else 0x0A, 0x78, 0xCA]


HIGH = [0x62, 0x51, 0xFC, 0x0F, 0x78, 0xCB]  # xmm9{k7}, xmm11
HIGH_Z = [0x62, 0x51, 0xFC, 0x8F, 0x78, 0xCB]
MEM = [0x62, 0xF1, 0xFC, 0x0A, 0x78, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF1, 0xFC, 0x8A, 0x78, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB1, 0xFC, 0x0B, 0x78, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF1, 0xFC, 0x0A, 0x78, 0xC9]  # xmm1{k2}, xmm1
ALIAS_Z = [0x62, 0xF1, 0xFC, 0x8A, 0x78, 0xC9]

# float64 lanes 1.5, 2.5 (truncate to 1, 2) and
# the old destination dwords; result upper 64 zeroed
SRC_D = [1.5, 2.5]
CVT_D = [0x00000001, 0x00000002]
OLD_D = [0xA0A0A0A0, 0xB1B1B1B1, 0xC2C2C2C2, 0xD3D3D3D3]


def pack_doubles(values):
    result = 0
    for lane, value in enumerate(values):
        bits = struct.unpack("<Q", struct.pack("<d", value))[0]
        result |= bits << (64 * lane)
    return result


def pack_dwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


def expected(mask, z, cvt=CVT_D, old=OLD_D):
    return pack_dwords([
        cvt[lane] if (mask >> lane) & 1 else (0 if z else old[lane])
        for lane in range(2)] + [0, 0])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcvttpd2udq", ("x", 1), ("x", 2), 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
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
                # unmasked, z without mask, EVEX.b (register
                # SAE and memory qword broadcast), L'L,
                # V'=0, EVEX.vvvv other than 1111,
                # vcvttps2udq (W=0), vcvttpd2uqq (pp=66),
                # pp=F3/F2, U=0, m-mmmm 00/0F38/0F3A,
                # vcvtpd2udq (opcode 79), opcode 7A,
                # dest/src xmm17/19, reserved P0 bit,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0xFC, 0x08, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x88, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x1A, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x1A, 0x78, 0x08],
                            [0x62, 0xF1, 0xFC, 0x2A, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x4A, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x6A, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x02, 0x78, 0xCA],
                            [0x62, 0xF1, 0xF4, 0x0A, 0x78, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x0A, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFE, 0x0A, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFF, 0x0A, 0x78, 0xCA],
                            [0x62, 0xF1, 0xF8, 0x0A, 0x78, 0xCA],
                            [0x62, 0xF0, 0xFC, 0x0A, 0x78, 0xCA],
                            [0x62, 0xF2, 0xFC, 0x0A, 0x78, 0xCA],
                            [0x62, 0xF3, 0xFC, 0x0A, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x79, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x7A, 0xCA],
                            [0x62, 0xE1, 0xFC, 0x0A, 0x78, 0xCA],
                            [0x62, 0xB1, 0xFC, 0x0A, 0x78, 0xCB],
                            [0x62, 0xF5, 0xFC, 0x0A, 0x78, 0xCA],
                            [0x66, 0x62, 0xF1, 0xFC, 0x0A, 0x78, 0xCA],
                            [0x48, 0x62, 0xF1, 0xFC, 0x0A, 0x78, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src float64 lanes 1.5, 2.5
        # convert to CVT_D, old dest dwords OLD_D,
        # upper 64 bits always zeroed.
        src = pack_doubles(SRC_D)
        old = pack_dwords(OLD_D)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in range(16):
                    for z in (0, 1):
                        m = run(mod, base(z=z), {1: old, 2: src},
                                k={2: mask})
                        self.assertEqual(m.xmm[1], expected(mask, z),
                                         (mask, z))
                # explicit native spot checks
                m = run(mod, base(), {1: old, 2: src}, k={2: 0x3})
                self.assertEqual(m.xmm[1], 0x0000000200000001)
                m = run(mod, base(z=1), {1: old, 2: src}, k={2: 0x1})
                self.assertEqual(m.xmm[1], 0x0000000000000001)
                # native edge pairs, mask 11
                for pair, want in (
                        ((0.9, 1.9), [0, 1]),
                        ((-0.9, -0.1), [0, 0]),
                        ((-1.0, -1.5),
                         [0xFFFFFFFF, 0xFFFFFFFF]),
                        ((float("nan"), float("inf")),
                         [0xFFFFFFFF, 0xFFFFFFFF]),
                        ((4294967295.9, 4294967296.0),
                         [0xFFFFFFFF, 0xFFFFFFFF]),
                        ((2147483648.9, 123456.75),
                         [0x80000000, 0x0001E240]),
                        ((3.9, 4.1), [3, 4])):
                    m = run(mod, base(), {1: old,
                            2: pack_doubles(pair)}, k={2: 0x3})
                    self.assertEqual(m.xmm[1],
                                     pack_dwords(want + [0, 0]),
                                     pair)
                m = run(mod, HIGH, {9: old, 11: src}, k={7: 0x2})
                self.assertEqual(m.xmm[9], expected(0x2, 0))
                m = run(mod, HIGH_Z, {9: old, 11: src}, k={7: 0x2})
                self.assertEqual(m.xmm[9], expected(0x2, 1))
                # mem128 source (native [rax]=src, mask 01)
                m = run(mod, MEM, {1: old}, regs={0: 0x1000},
                        mem={0x1000: src}, k={2: 0x1})
                self.assertEqual(m.xmm[1], expected(0x1, 0))
                # alias dest = source (native): float64
                # lanes 2.9, 5.1 under mask 01 merging
                # keep the high dword of 2.9 in lane 1
                alias = pack_doubles([2.9, 5.1])
                m = run(mod, ALIAS, {1: alias}, k={2: 0x1})
                self.assertEqual(m.xmm[1], pack_dwords(
                    [2, 0x40073333, 0, 0]))
                m = run(mod, ALIAS_Z, {1: alias}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_dwords(
                    [0, 5, 0, 0]))
                m = run(mod, ALIAS, {1: alias}, k={2: 0})
                self.assertEqual(m.xmm[1], pack_dwords(
                    [0x33333333, 0x40073333, 0, 0]))
                m = run(mod, ALIAS_Z, {1: alias}, k={2: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
