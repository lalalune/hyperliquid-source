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


# vfmadd132pd xmm3, xmm2, xmm1: xmm3 = xmm3 * xmm1 + xmm2
CASE = [0xC4, 0xE2, 0xE9, 0x98, 0xD9]


def pack64(lanes):
    return sum((bits & 0xFFFFFFFFFFFFFFFF) << (64 * i)
               for i, bits in enumerate(lanes))


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


INF = 0x7FF0000000000000
NEG_INF = 0xFFF0000000000000
INDEF = 0xFFF8000000000000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vfmadd132pd", ("x", 3), ("x", 1), 2, 5))
                # vfmadd132pd xmm11, xmm9, xmm10 (high registers)
                row = dec(mod, [0xC4, 0x42, 0xB1, 0x98, 0xDA])
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 11), ("x", 10), 9, 5))
                # vfmadd132pd xmm3, xmm2, [rax+16] (mem128)
                row = dec(mod, [0xC4, 0xE2, 0xE9, 0x98, 0x58, 0x10])
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 3), ("m", 0, None, 1, 16, False), 2, 6))
                # RIP-relative mem128
                row = dec(mod, [0xC4, 0xE2, 0xE9, 0x98, 0x1D, 0, 0, 0, 0])
                self.assertEqual(row.b[0], "m")
                self.assertEqual(row.size, 9)
                # L=1, W=0 (vfmadd132ps), pp none/F3/F2,
                # m-mmmm 0F/0F3A/none, opcode 99 (sd), A8 (213),
                # B8 (231), 9C (vfnmadd132pd) and other opcodes,
                # 2-byte VEX, legacy prefix or REX before VEX, EVEX
                for raw in ([0xC4, 0xE2, 0xED, 0x98, 0xD9],
                            [0xC4, 0xE2, 0x69, 0x98, 0xD9],
                            [0xC4, 0xE2, 0xE8, 0x98, 0xD9],
                            [0xC4, 0xE2, 0xEA, 0x98, 0xD9],
                            [0xC4, 0xE2, 0xEB, 0x98, 0xD9],
                            [0xC4, 0xE1, 0xE9, 0x98, 0xD9],
                            [0xC4, 0xE3, 0xE9, 0x98, 0xD9],
                            [0xC4, 0xE0, 0xE9, 0x98, 0xD9],
                            [0xC4, 0xE2, 0xE9, 0x99, 0xD9],
                            [0xC4, 0xE2, 0xE9, 0xA8, 0xD9],
                            [0xC4, 0xE2, 0xE9, 0xB8, 0xD9],
                            [0xC4, 0xE2, 0xE9, 0x9C, 0xD9],
                            [0xC4, 0xE2, 0xE9, 0x97, 0xD9],
                            [0xC5, 0xE9, 0x98, 0xD9],
                            [0x66, 0xC4, 0xE2, 0xE9, 0x98, 0xD9],
                            [0xF3, 0xC4, 0xE2, 0xE9, 0x98, 0xD9],
                            [0x48, 0xC4, 0xE2, 0xE9, 0x98, 0xD9],
                            [0x62, 0xF2, 0xE9, 0x08, 0x98, 0xD9]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="basic"):
                # [1.5,-2] * [4,3] + [0.25,10] = [6.25,4]
                m = run(mod, CASE, {3: pack64([f64(1.5), f64(-2.0)]),
                                    2: pack64([f64(0.25), f64(10.0)]),
                                    1: pack64([f64(4.0), f64(3.0)])})
                self.assertEqual(m.xmm[3], pack64([f64(6.25), f64(4.0)]))
            with self.subTest(mod=mod.__name__, op="single-rounding"):
                # Native: (1+2^-52)^2 - 1 = 2^-51 + 2^-104,
                # rounded once; 2^53 * 1.5 + 1 rounds to even
                m = run(mod, CASE,
                        {3: pack64([f64(1.0000000000000002),
                                    f64(9007199254740992.0)]),
                         2: pack64([f64(-1.0), f64(1.0)]),
                         1: pack64([f64(1.0000000000000002), f64(1.5)])})
                self.assertEqual(m.xmm[3],
                                 pack64([0x3CC0000000000000,
                                         0x4348000000000000]))
            with self.subTest(mod=mod.__name__, op="inf-nan"):
                # inf*0 + 1 and 2*inf + -inf: indefinite QNaN
                m = run(mod, CASE, {3: pack64([INF, f64(2.0)]),
                                    2: pack64([f64(1.0), NEG_INF]),
                                    1: pack64([0, INF])})
                self.assertEqual(m.xmm[3], pack64([INDEF, INDEF]))
                # NaN order dest, then r/m, then addend; sNaN quieted
                m = run(mod, CASE,
                        {3: pack64([0x7FF8000000000001, f64(2.0)]),
                         2: pack64([0x7FF8000000000002,
                                    0x7FF8000000000002]),
                         1: pack64([0x7FF8000000000003,
                                    0x7FF8000000000003])})
                self.assertEqual(m.xmm[3],
                                 pack64([0x7FF8000000000001,
                                         0x7FF8000000000003]))
                m = run(mod, CASE,
                        {3: pack64([f64(2.0), f64(2.0)]),
                         2: pack64([0x7FF0000000000001, f64(1.0)]),
                         1: pack64([f64(2.0), 0x7FF0000000000001])})
                self.assertEqual(m.xmm[3],
                                 pack64([0x7FF8000000000001,
                                         0x7FF8000000000001]))
            with self.subTest(mod=mod.__name__, op="zero-overflow-sub"):
                # -0*3 + -0 = -0; -0*3 + 0 = +0 (native)
                m = run(mod, CASE,
                        {3: pack64([0x8000000000000000, 0x8000000000000000]),
                         2: pack64([0x8000000000000000, 0]),
                         1: pack64([f64(3.0), f64(3.0)])})
                self.assertEqual(m.xmm[3], pack64([0x8000000000000000, 0]))
                # min subnormal * 0.5 + 0 = +0 (tie to even);
                # 1e308 * 10 + 0 = +inf (native)
                m = run(mod, CASE, {3: pack64([1, f64(1e308)]),
                                    2: pack64([0, 0]),
                                    1: pack64([f64(0.5), f64(10.0)])})
                self.assertEqual(m.xmm[3], pack64([0, INF]))
            with self.subTest(mod=mod.__name__, op="memory"):
                # vfmadd132pd xmm3, xmm2, [rax+16]
                m = run(mod, [0xC4, 0xE2, 0xE9, 0x98, 0x58, 0x10],
                        {3: pack64([f64(2.0), f64(3.0)]),
                         2: pack64([f64(1.0), f64(1.0)])},
                        regs={0: 0x1000},
                        mem={0x1010: pack64([f64(10.0), f64(100.0)])})
                self.assertEqual(m.xmm[3], pack64([f64(21.0), f64(301.0)]))
            with self.subTest(mod=mod.__name__, op="high-alias"):
                # vfmadd132pd xmm11, xmm9, xmm10
                m = run(mod, [0xC4, 0x42, 0xB1, 0x98, 0xDA],
                        {11: pack64([f64(2.0), f64(2.0)]),
                         9: pack64([f64(1.0), f64(1.0)]),
                         10: pack64([f64(10.0), f64(100.0)])})
                self.assertEqual(m.xmm[11], pack64([f64(21.0), f64(201.0)]))
                # dest aliases addend and r/m: xmm2 = xmm2*xmm2 + xmm2
                m = run(mod, [0xC4, 0xE2, 0xE9, 0x98, 0xD2],
                        {2: pack64([f64(3.0), f64(-1.0)])})
                self.assertEqual(m.xmm[2], pack64([f64(12.0), f64(0.0)]))


if __name__ == "__main__":
    unittest.main()
