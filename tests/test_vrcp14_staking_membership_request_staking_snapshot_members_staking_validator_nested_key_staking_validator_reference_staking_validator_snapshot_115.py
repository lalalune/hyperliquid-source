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


# dest xmm1, scalar merge source xmm2 (vvvv), operand xmm3.
CASES = {'vrcp14ps': [0x62, 0xF2, 0x7D, 0x08, 0x4C, 0xCB],
         'vrcp14pd': [0x62, 0xF2, 0xFD, 0x08, 0x4C, 0xCB],
         'vrcp14ss': [0x62, 0xF2, 0x6D, 0x08, 0x4D, 0xCB],
         'vrcp14sd': [0x62, 0xF2, 0xED, 0x08, 0x4D, 0xCB],
         'vrsqrt14ps': [0x62, 0xF2, 0x7D, 0x08, 0x4E, 0xCB],
         'vrsqrt14pd': [0x62, 0xF2, 0xFD, 0x08, 0x4E, 0xCB],
         'vrsqrt14ss': [0x62, 0xF2, 0x6D, 0x08, 0x4F, 0xCB],
         'vrsqrt14sd': [0x62, 0xF2, 0xED, 0x08, 0x4F, 0xCB]}


def packf(lanes):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
               for i, v in enumerate(lanes))


def packd(lanes):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
               for i, v in enumerate(lanes))


def lanesf(value):
    return [struct.unpack("<f", struct.pack(
        "<I", (value >> (32 * i)) & 0xFFFFFFFF))[0] for i in range(4)]


class Rcp14Tests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.cc, 2 if op.endswith(("ss", "sd")) else 0)
                    self.assertEqual(row.size, 6)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Extended dest/merge/operand registers.
                row = dec(mod, [0x62, 0x52, 0x7D, 0x08, 0x4C, 0xCB])
                self.assertEqual((row.a, row.b), (("x", 9), ("x", 11)))
                row = dec(mod, [0x62, 0x52, 0x2D, 0x08, 0x4D, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                # Memory operand and disp8 scaled by operand
                # size: 16 packed, 8 sd, 4 ss.
                row = dec(mod, [0x62, 0xF2, 0xFD, 0x08, 0x4C, 0x08])
                self.assertEqual(row.b, ("m", 0, None, 1, 0, False))
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0x4E,
                                0x48, 0x04])
                self.assertEqual(row.b, ("m", 0, None, 1, 64, False))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x08, 0x4D,
                                0x48, 0x02])
                self.assertEqual(row.b, ("m", 0, None, 1, 16, False))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x4D,
                                0x48, 0x04])
                self.assertEqual(row.b, ("m", 0, None, 1, 16, False))
                # Masked, zeroing, broadcast, 256-bit, wrong
                # pp/mm, non-reserved packed vvvv/V', and
                # registers above xmm15 are rejected.
                for raw in ([0x62, 0xF2, 0x7D, 0x09, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x88, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x18, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x28, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7C, 0x08, 0x4C, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x08, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x00, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x4D, 0xCB],
                            [0x62, 0xE2, 0x7D, 0x08, 0x4C, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        inf = float("inf")
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Packed, exact for powers of two.
                m = run(mod, CASES['vrcp14ps'],
                        {3: packf([2.0, 4.0, 0.5, -8.0])})
                self.assertEqual(lanesf(m.xmm[1]),
                                 [0.5, 0.25, 2.0, -0.125])
                m = run(mod, CASES['vrsqrt14ps'],
                        {3: packf([4.0, 16.0, 0.25, 1.0])})
                self.assertEqual(lanesf(m.xmm[1]),
                                 [0.5, 0.25, 2.0, 1.0])
                m = run(mod, CASES['vrcp14pd'],
                        {3: packd([2.0, 4.0])})
                self.assertEqual(m.xmm[1], packd([0.5, 0.25]))
                m = run(mod, CASES['vrsqrt14pd'],
                        {3: packd([4.0, 16.0])})
                self.assertEqual(m.xmm[1], packd([0.5, 0.25]))
                # Approximation bound: relative error < 2^-14.
                m = run(mod, CASES['vrcp14pd'],
                        {3: packd([3.0, 7.0])})
                got = struct.unpack("<d", struct.pack(
                    "<Q", m.xmm[1] & 0xFFFFFFFFFFFFFFFF))[0]
                self.assertLess(abs(got - 1.0 / 3.0) / (1.0 / 3.0),
                                2 ** -14)
                # Scalar merge from the vvvv source.
                m = run(mod, CASES['vrcp14ss'],
                        {2: packf([6.0, 7.0, 8.0, 9.0]),
                         3: packf([4.0, 0.0, 0.0, 0.0])})
                self.assertEqual(lanesf(m.xmm[1]),
                                 [0.25, 7.0, 8.0, 9.0])
                m = run(mod, CASES['vrsqrt14sd'],
                        {2: packd([6.0, 9.0]),
                         3: packd([4.0, 0.0])})
                self.assertEqual(m.xmm[1], packd([0.5, 9.0]))
                # Special cases (hardware-checked): rcp of
                # -inf/inf/0/-0, rsqrt of inf/0/-0/-4.
                m = run(mod, CASES['vrcp14ps'],
                        {3: packf([-inf, inf, 0.0, -0.0])})
                self.assertEqual(m.xmm[1], 0xFF8000007F8000000000000080000000)
                m = run(mod, CASES['vrsqrt14ps'],
                        {3: packf([inf, 0.0, -0.0, -4.0])})
                self.assertEqual(m.xmm[1], 0xFFC00000FF8000007F80000000000000)
                # Scalar operand from memory at [rax+16].
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x4D,
                              0x48, 0x02],
                        {2: packd([6.0, 9.0])}, {0: 0x1000},
                        {0x1010: packd([2.0, 0.0])})
                self.assertEqual(m.xmm[1], packd([0.5, 9.0]))

if __name__ == "__main__":
    unittest.main()
