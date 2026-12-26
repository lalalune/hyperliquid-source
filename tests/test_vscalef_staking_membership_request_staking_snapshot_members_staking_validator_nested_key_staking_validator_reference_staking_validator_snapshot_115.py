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


# vscalefpd/ps/sd/ss xmm1, xmm2, xmm3
CASES = {'vscalefpd': [0x62, 0xF2, 0xED, 0x08, 0x2C, 0xCB],
         'vscalefps': [0x62, 0xF2, 0x6D, 0x08, 0x2C, 0xCB],
         'vscalefsd': [0x62, 0xF2, 0xED, 0x08, 0x2D, 0xCB],
         'vscalefss': [0x62, 0xF2, 0x6D, 0x08, 0x2D, 0xCB]}


def d(*vals):
    return int.from_bytes(b"".join(struct.pack("<d", v) for v in vals),
                          "little")


def f(*vals):
    return int.from_bytes(b"".join(struct.pack("<f", v) for v in vals),
                          "little")


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.cc, 2)
                    self.assertEqual(row.b, ("x", 3))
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
                # Extended dest/SRC1/source (vscalefsd).
                row = dec(mod, [0x62, 0x52, 0xAD, 0x08, 0x2D, 0xCB])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.cc, 10)
                self.assertEqual(row.b, ("x", 11))

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Hardware-verified: 1.5 * 2^trunc(2.9) = 6,
                # -0.0 * 2^3 = -0.0.
                m = run(mod, CASES["vscalefpd"],
                        {2: d(1.5, -0.0), 3: d(2.9, 3.0)})
                self.assertEqual(m.xmm[1], d(6.0, -0.0))
                # 1.5*2^-2=0.375, 2*2^10=2048, 1.5*2^0=1.5,
                # 1.5*2^-1=0.75 (trunc toward zero).
                m = run(mod, CASES["vscalefps"],
                        {2: f(1.5, 2.0, 1.5, 1.5),
                         3: f(-2.9, 10.0, 0.5, -1.2)})
                self.assertEqual(m.xmm[1], f(0.375, 2048.0, 1.5, 0.75))
                # Scalar: low lane scaled, upper from SRC1.
                m = run(mod, CASES["vscalefsd"],
                        {2: d(1.5, 9.0), 3: d(2.0, 7.0)})
                self.assertEqual(m.xmm[1], d(6.0, 9.0))
                m = run(mod, CASES["vscalefss"],
                        {2: f(1.5, 9.0, 8.0, 7.0),
                         3: f(-1.0, 0.0, 0.0, 0.0)})
                self.assertEqual(m.xmm[1], f(0.75, 9.0, 8.0, 7.0))
                # Memory source (packed pd and scalar ss).
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x2C, 0x08],
                        {2: d(1.5, 1.5)}, {0: 0x1000},
                        {0x1000: d(1.0, -1.0)})
                self.assertEqual(m.xmm[1], d(3.0, 0.75))
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x2D, 0x08],
                        {2: f(2.0, 9.0, 8.0, 7.0)}, {0: 0x1000},
                        {0x1000: f(3.0)})
                self.assertEqual(m.xmm[1], f(16.0, 9.0, 8.0, 7.0))
                # Specials (hardware): inf stays inf, 0 by
                # 2^+inf is indefinite QNaN, finite by 2^-inf
                # is signed zero, overflow inf, underflow 0.
                inf = float("inf")
                m = run(mod, CASES["vscalefpd"],
                        {2: d(inf, 0.0), 3: d(2.0, inf)})
                self.assertEqual(m.xmm[1],
                                 d(inf, 0.0) | (0xFFF8 << 48 << 64))
                m = run(mod, CASES["vscalefsd"],
                        {2: d(-1.5, 9.0), 3: d(-inf, 0.0)})
                self.assertEqual(m.xmm[1], d(-0.0, 9.0))
                m = run(mod, CASES["vscalefsd"],
                        {2: d(1.5, 9.0), 3: d(1e9, 0.0)})
                self.assertEqual(m.xmm[1], d(inf, 9.0))
                m = run(mod, CASES["vscalefsd"],
                        {2: d(1.5, 9.0), 3: d(-1e9, 0.0)})
                self.assertEqual(m.xmm[1], d(0.0, 9.0))
                # NaN quieted and propagated with payload.
                m = run(mod, CASES["vscalefsd"],
                        {2: 0x7FF4000000000001, 3: d(2.0)})
                self.assertEqual(m.xmm[1] & ((1 << 64) - 1),
                                 0x7FFC000000000001)


if __name__ == "__main__":
    unittest.main()
