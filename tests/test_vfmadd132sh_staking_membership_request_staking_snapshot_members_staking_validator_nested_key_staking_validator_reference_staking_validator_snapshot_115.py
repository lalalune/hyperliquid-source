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


# dest xmm1, vvvv xmm2, r/m xmm3; opcode low nibble picks
# the kind, 9x/Ax/Bx picks 132/213/231.
_KINDS = {6: "vfmaddsub", 7: "vfmsubadd", 8: "vfmadd",
          9: "vfmadd", 0xA: "vfmsub", 0xB: "vfmsub",
          0xC: "vfnmadd", 0xD: "vfnmadd",
          0xE: "vfnmsub", 0xF: "vfnmsub"}
CASES = {}
for _hi, _form in ((0x90, "132"), (0xA0, "213"), (0xB0, "231")):
    for _lo, _kind in _KINDS.items():
        _op = _kind + _form + ("sh" if _lo & 1 and _lo > 7 else "ph")
        CASES[_op] = [0x62, 0xF6, 0x6D, 0x08, _hi | _lo, 0xCB]


def h(value):
    return struct.unpack("<H", struct.pack("<e", value))[0]


def lowh(value):
    return struct.unpack("<e", struct.pack("<H", value & 0xFFFF))[0]


def lanes(values):
    out = 0
    for i, value in enumerate(values):
        out |= h(value) << (16 * i)
    return out


def lane_values(value):
    return [lowh(value >> (16 * i)) for i in range(8)]


class Fp16FmaTests(unittest.TestCase):
    def test_decode(self):
        self.assertEqual(len(CASES), 30)
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.cc, 2)
                    self.assertEqual(row.size, 6)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Extended: vfmadd132sh xmm9, xmm10, xmm11.
                row = dec(mod, [0x62, 0x56, 0x2D, 0x08, 0x99, 0xCB])
                self.assertEqual((row.a, row.cc, row.b),
                                 (("x", 9), 10, ("x", 11)))
                # Memory r/m, disp8 scaled by 2 / 16.
                row = dec(mod, [0x62, 0xF6, 0x6D, 0x08, 0x99, 0x48, 0x01])
                self.assertEqual(row.b, ("m", 0, None, 1, 2, False))
                row = dec(mod, [0x62, 0xF6, 0x6D, 0x08, 0x98, 0x48, 0x01])
                self.assertEqual(row.b, ("m", 0, None, 1, 16, False))
                # Masked, zeroing, broadcast, 256-bit length,
                # W=1, U=0, wrong pp, wrong map, high dest,
                # high vvvv.
                for raw in ([0x62, 0xF6, 0x6D, 0x09, 0x99, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x88, 0x99, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x18, 0x99, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x28, 0x98, 0xCB],
                            [0x62, 0xF6, 0xED, 0x08, 0x99, 0xCB],
                            [0x62, 0xF6, 0x69, 0x08, 0x99, 0xCB],
                            [0x62, 0xF6, 0x6C, 0x08, 0x99, 0xCB],
                            [0x62, 0xF5, 0x6D, 0x08, 0x99, 0xCB],
                            [0x62, 0xE6, 0x6D, 0x08, 0x99, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x00, 0x99, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute_scalar(self):
        inf = float("inf")
        upper = 0xABCD << 112
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # 132: dest*rm+vvvv, upper merged from dest.
                m = run(mod, CASES["vfmadd132sh"],
                        {1: upper | h(2.0), 2: h(3.0), 3: h(4.0)})
                self.assertEqual(lowh(m.xmm[1]), 11.0)
                self.assertEqual(m.xmm[1] & ~0xFFFF, upper)
                # 213: vvvv*dest+rm, upper merged from vvvv.
                m = run(mod, CASES["vfmadd213sh"],
                        {1: h(4.0), 2: upper | h(2.0), 3: h(3.0)})
                self.assertEqual(lowh(m.xmm[1]), 11.0)
                self.assertEqual(m.xmm[1] & ~0xFFFF, upper)
                # 231: vvvv*rm+dest.
                m = run(mod, CASES["vfmadd231sh"],
                        {1: h(3.0), 2: upper | h(2.0), 3: h(4.0)})
                self.assertEqual(lowh(m.xmm[1]), 11.0)
                self.assertEqual(m.xmm[1] & ~0xFFFF, upper)
                m = run(mod, CASES["vfmsub132sh"],
                        {1: h(2.0), 2: h(3.0), 3: h(4.0)})
                self.assertEqual(lowh(m.xmm[1]), 5.0)
                m = run(mod, CASES["vfnmadd132sh"],
                        {1: h(2.0), 2: h(3.0), 3: h(4.0)})
                self.assertEqual(lowh(m.xmm[1]), -5.0)
                m = run(mod, CASES["vfnmsub132sh"],
                        {1: h(2.0), 2: h(3.0), 3: h(4.0)})
                self.assertEqual(lowh(m.xmm[1]), -11.0)
                # Single rounding: (1+2^-10)^2 - (1+2^-9) is
                # exactly 2^-20; rounding the product to half
                # first would give 0.
                a = 1.0 + 2.0 ** -10
                m = run(mod, CASES["vfmsub132sh"],
                        {1: h(a), 2: h(1.0 + 2.0 ** -9), 3: h(a)})
                self.assertEqual(lowh(m.xmm[1]), 2.0 ** -20)
                # Invalid, NaN quieting, overflow, signed zero.
                m = run(mod, CASES["vfmadd132sh"],
                        {1: h(inf), 2: h(1.0), 3: h(0.0)})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0xFE00)
                m = run(mod, CASES["vfmadd132sh"],
                        {1: h(2.0), 2: h(-inf), 3: h(inf)})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0xFE00)
                m = run(mod, CASES["vfmadd132sh"],
                        {1: 0x7D00, 2: h(1.0), 3: h(2.0)})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0x7F00)
                m = run(mod, CASES["vfmadd132sh"],
                        {1: h(256.0), 2: h(0.0), 3: h(256.0)})
                self.assertEqual(lowh(m.xmm[1]), inf)
                m = run(mod, CASES["vfnmadd132sh"],
                        {1: h(0.0), 2: h(-0.0), 3: h(4.0)})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0x8000)
                m = run(mod, CASES["vfmadd132sh"],
                        {1: h(0.0), 2: h(-0.0), 3: h(4.0)})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0x0000)
                # Memory r/m at [rax+2].
                m = run(mod, [0x62, 0xF6, 0x6D, 0x08, 0x99, 0x48, 0x01],
                        {1: h(2.0), 2: h(3.0)}, {0: 0x1000},
                        {0x1002: h(4.0)})
                self.assertEqual(lowh(m.xmm[1]), 11.0)

    def test_execute_packed(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # 132ph: dest lanes * rm lanes + vvvv lanes.
                m = run(mod, CASES["vfmadd132ph"],
                        {1: lanes([1, 2, 3, 4, 5, 6, 7, 8]),
                         2: lanes([10] * 8),
                         3: lanes([2] * 8)})
                self.assertEqual(lane_values(m.xmm[1]),
                                 [12, 14, 16, 18, 20, 22, 24, 26])
                # addsub: even lanes subtract, odd add.
                m = run(mod, CASES["vfmaddsub132ph"],
                        {1: lanes([2] * 8), 2: lanes([3] * 8),
                         3: lanes([4] * 8)})
                self.assertEqual(lane_values(m.xmm[1]),
                                 [5, 11, 5, 11, 5, 11, 5, 11])
                # subadd: even lanes add, odd subtract.
                m = run(mod, CASES["vfmsubadd132ph"],
                        {1: lanes([2] * 8), 2: lanes([3] * 8),
                         3: lanes([4] * 8)})
                self.assertEqual(lane_values(m.xmm[1]),
                                 [11, 5, 11, 5, 11, 5, 11, 5])
                m = run(mod, CASES["vfnmsub231ph"],
                        {1: lanes([3] * 8), 2: lanes([2] * 8),
                         3: lanes([4] * 8)})
                self.assertEqual(lane_values(m.xmm[1]), [-11] * 8)
                # Memory r/m at [rax+16].
                m = run(mod, [0x62, 0xF6, 0x6D, 0x08, 0x98, 0x48, 0x01],
                        {1: lanes([2] * 8), 2: lanes([3] * 8)},
                        {0: 0x1000}, {0x1010: lanes([4] * 8)})
                self.assertEqual(lane_values(m.xmm[1]), [11] * 8)

if __name__ == "__main__":
    unittest.main()
