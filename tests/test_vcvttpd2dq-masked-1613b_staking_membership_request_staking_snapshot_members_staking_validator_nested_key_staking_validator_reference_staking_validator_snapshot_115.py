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
    machine.k = [1] * 8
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


# vcvttpd2dq xmm1{k2}, xmm3 (merging); P2 = 0x08 | aaa
def base(aaa=2, z=0):
    return [0x62, 0xF1, 0xFD, 0x08 | aaa | (z << 7), 0xE6, 0xCB]


HIGH = [0x62, 0x51, 0xFD, 0x0F, 0xE6, 0xCB]  # xmm9{k7}, xmm11
MEM = [0x62, 0xF1, 0xFD, 0x09, 0xE6, 0x08]  # xmm1{k1}, [rax]
MEM16 = [0x62, 0xF1, 0xFD, 0x8B, 0xE6, 0x48, 0x01]  # {k3}{z} [rax+16]


def alias(z=0):
    return [0x62, 0xF1, 0xFD, 0x09 | (z << 7), 0xE6, 0xC9]


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= struct.unpack("<Q", struct.pack("<d", value))[0] << (64 * lane)
    return result


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


def pack_i(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFFFFFF) << (32 * lane)
    return result


OLD = pack_i([111, 222, 333, 444])
SRC = pack([1.9, -1.9])
CONV = [1, -1]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcvttpd2dq_masked", ("x", 1), ("x", 3),
                                  2, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 1 << 3)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 1))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False),
                                  3 | 1 << 3, 7))
                # unmasked aaa=0, z without mask, EVEX.b,
                # L'L != 00 (256/512/11), V'=0, pp none/F3/F2
                # (F2 form is vcvtpd2dq), W=0, EVEX.vvvv != 1111,
                # m-mmmm 00/0F38/0F3A, opcode E5/E7,
                # dest/src xmm17+, legacy/REX prefix
                for raw in ([0x62, 0xF1, 0xFD, 0x08, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x88, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x1A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x2A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x4A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x6A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x02, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFC, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFE, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xF5, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF0, 0xFD, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF3, 0xFD, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x0A, 0xE5, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x0A, 0xE7, 0xCB],
                            [0x62, 0xE1, 0xFD, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xB1, 0xFD, 0x0A, 0xE6, 0xCB],
                            [0x66, 0x62, 0xF1, 0xFD, 0x0A, 0xE6, 0xCB],
                            [0x48, 0x62, 0xF1, 0xFD, 0x0A, 0xE6, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for k in range(8):
                    # bits above lane 1 ignored (k 4-7 == k 0-3);
                    # upper 64 bits always zero (native old
                    # [111, 222, 333, 444] -> [.., .., 0, 0])
                    want_m = [CONV[i] if k >> i & 1 else
                              [111, 222][i] for i in range(2)] + [0, 0]
                    want_z = [CONV[i] if k >> i & 1 else 0
                              for i in range(2)] + [0, 0]
                    m = run(mod, base(), {3: SRC, 1: OLD}, k={2: k})
                    self.assertEqual(m.xmm[1], pack_i(want_m), k)
                    m = run(mod, base(z=1), {3: SRC, 1: OLD}, k={2: k})
                    self.assertEqual(m.xmm[1], pack_i(want_z), k)
                # truncation toward zero, bounds, invalid
                cases = (([2147483647.9, -2147483648.9],
                          [2147483647, -2147483648, 0, 0]),
                         ([2147483648.0, -2147483649.0],
                          [-2147483648, -2147483648, 0, 0]),
                         ([-0.9, 0.9], [0, 0, 0, 0]),
                         ([1e30, -1e30],
                          [-2147483648, -2147483648, 0, 0]),
                         ([-2147483648.0, 2147483647.0],
                          [-2147483648, 2147483647, 0, 0]),
                         ([2.5, -2.5], [2, -2, 0, 0]))
                for src, want in cases:
                    m = run(mod, base(), {3: pack(src), 1: OLD}, k={2: 3})
                    self.assertEqual(m.xmm[1], pack_i(want), src)
                # NaN (quiet and signaling) and infinities -> indefinite
                for bits in ([0x7FF8000000000001, 0x7FF0000000000000],
                             [0x7FF0000000000001, 0xFFF0000000000000]):
                    m = run(mod, base(), {3: pack_bits(bits), 1: OLD},
                            k={2: 3})
                    self.assertEqual(m.xmm[1], pack_i(
                        [-2147483648, -2147483648, 0, 0]), bits)
                # masked-off invalid lane keeps old (merging)
                m = run(mod, base(), {3: pack_bits(
                    [0x7FF8000000000001,
                     struct.unpack("<Q", struct.pack("<d", 5.9))[0]]),
                    1: OLD}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_i([111, 5, 0, 0]))
                # high regs and writemask
                m = run(mod, HIGH, {11: SRC, 9: OLD}, k={7: 2})
                self.assertEqual(m.xmm[9], pack_i([111, -1, 0, 0]))
                m = run(mod, HIGH, {11: SRC, 9: OLD}, k={7: 5})
                self.assertEqual(m.xmm[9], pack_i([1, 222, 0, 0]))
                # memory sources
                m = run(mod, MEM, {1: OLD}, {0: 0x1000},
                        {0x1000: SRC}, k={1: 1})
                self.assertEqual(m.xmm[1], pack_i([1, 222, 0, 0]))
                m = run(mod, MEM16, {1: OLD}, {0: 0x1000},
                        {0x1000: pack([9.5, 9.5]), 0x1010: SRC}, k={3: 2})
                self.assertEqual(m.xmm[1], pack_i([0, -1, 0, 0]))
                # alias dest=src (native vectors)
                m = run(mod, alias(), {1: SRC}, k={1: 1})
                self.assertEqual(m.xmm[1],
                                 1 | ((SRC >> 32 & 0xFFFFFFFF) << 32))
                m = run(mod, alias(z=1), {1: SRC}, k={1: 2})
                self.assertEqual(m.xmm[1], pack_i([0, -1, 0, 0]))
                m = run(mod, alias(), {1: SRC}, k={1: 0})
                self.assertEqual(m.xmm[1], SRC & 0xFFFFFFFFFFFFFFFF)


if __name__ == "__main__":
    unittest.main()
