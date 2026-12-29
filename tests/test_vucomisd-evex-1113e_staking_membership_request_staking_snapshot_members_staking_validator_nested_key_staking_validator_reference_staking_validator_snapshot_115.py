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
    machine.k = [0xFFFF] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = True
    machine.pf = machine.af = True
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


# vucomisd xmm1, xmm2 (EVEX, aaa=0)
BASE = [0x62, 0xF1, 0xFD, 0x08, 0x2E, 0xCA]
HIGH = [0x62, 0x51, 0xFD, 0x08, 0x2E, 0xD3]  # xmm10, xmm11
MEM = [0x62, 0xF1, 0xFD, 0x08, 0x2E, 0x08]  # xmm1, [rax]
MEM8 = [0x62, 0xF1, 0xFD, 0x08, 0x2E, 0x48, 0x01]  # [rax+8] disp8=1 scaled by 8
MEMNEG = [0x62, 0xF1, 0xFD, 0x08, 0x2E, 0x48, 0xFF]  # [rax-8]
SIB = [0x62, 0xB1, 0xFD, 0x08, 0x2E, 0x0C, 0x01]  # xmm1, [rcx+r8]
MASKED = [0x62, 0xF1, 0xFD, 0x0A, 0x2E, 0xCA]  # aaa=k2, native #UD


def pack_doubles(values):
    result = 0
    for lane, value in enumerate(values):
        bits = struct.unpack("<Q", struct.pack("<d", value))[0]
        result |= bits << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vucomisd", ("x", 1), ("x", 2), 6, 8))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 10), ("x", 11)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("m", 0, None, 1, 0, False)))
                row = dec(mod, MEM8)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 8, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -8, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("m", 1, 8, 1, 0, False)))
                for raw in (MASKED,
                            [0x62, 0xF1, 0xFD, 0x0F, 0x2E, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x88, 0x2E, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x28, 0x2E, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x48, 0x2E, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x68, 0x2E, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x18, 0x2E, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x18, 0x2E, 0x08],
                            [0x62, 0xF1, 0x7D, 0x08, 0x2E, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x08, 0x2E, 0xCA],
                            [0x62, 0xF1, 0xFE, 0x08, 0x2E, 0xCA],
                            [0x62, 0xF1, 0xFF, 0x08, 0x2E, 0xCA],
                            [0x62, 0xF1, 0xF5, 0x08, 0x2E, 0xCA],
                            [0x62, 0xF1, 0x85, 0x08, 0x2E, 0xCA],
                            [0x62, 0xF1, 0xF9, 0x08, 0x2E, 0xCA],
                            [0x62, 0xF0, 0xFD, 0x08, 0x2E, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x08, 0x2E, 0xCA],
                            [0x62, 0xF3, 0xFD, 0x08, 0x2E, 0xCA],
                            [0x62, 0xF5, 0xFD, 0x08, 0x2E, 0xCA],
                            [0x62, 0xF9, 0xFD, 0x08, 0x2E, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x00, 0x2E, 0xCA],
                            [0x62, 0xE1, 0xFD, 0x08, 0x2E, 0xCA],
                            [0x62, 0xB1, 0xFD, 0x08, 0x2E, 0xCA],
                            [0x66, 0x62, 0xF1, 0xFD, 0x08, 0x2E, 0xCA],
                            [0x48, 0x62, 0xF1, 0xFD, 0x08, 0x2E, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native flag vectors (ZF, PF, CF);
        # OF/SF/AF preset true in run() and
        # cleared in every case, xmm1 and
        # xmm2 unchanged (no xmm write).
        nan = float("nan")
        cases = ((1.0, 2.0, (False, False, True)),
                 (2.0, 1.0, (False, False, False)),
                 (1.0, 1.0, (True, False, False)),
                 (nan, 1.0, (True, True, True)),
                 (1.0, nan, (True, True, True)),
                 (-0.0, 0.0, (True, False, False)),
                 (float("inf"), 1.0, (False, False, False)),
                 (1.0, float("inf"), (False, False, True)))
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for x, y, expected in cases:
                    m = run(mod, BASE,
                            {1: pack_doubles([x, 999.0]),
                             2: pack_doubles([y, -999.0])})
                    self.assertEqual((m.zf, m.pf, m.cf), expected, (x, y))
                    self.assertEqual((m.of, m.sf, m.af),
                                     (False, False, False), (x, y))
                    self.assertEqual(m.xmm[1], pack_doubles([x, 999.0]))
                    self.assertEqual(m.xmm[2], pack_doubles([y, -999.0]))
                m = run(mod, HIGH, {10: pack_doubles([1.0, 0.0]),
                                    11: pack_doubles([2.0, 0.0])})
                self.assertEqual((m.zf, m.pf, m.cf), (False, False, True))
                m = run(mod, MEM, {1: pack_doubles([1.0, 0.0])},
                        {0: 0x1000},
                        {0x1000: pack_doubles([2.0, 0.0])})
                self.assertEqual((m.zf, m.pf, m.cf), (False, False, True))
                m = run(mod, MEM8, {1: pack_doubles([1.0, 0.0])},
                        {0: 0x1000},
                        {0x1008: pack_doubles([2.0, 0.0])})
                self.assertEqual((m.zf, m.pf, m.cf), (False, False, True))
                m = run(mod, MEMNEG, {1: pack_doubles([2.0, 0.0])},
                        {0: 0x1000},
                        {0x0FF8: pack_doubles([1.0, 0.0])})
                self.assertEqual((m.zf, m.pf, m.cf), (False, False, False))
                m = run(mod, SIB, {1: pack_doubles([1.0, 0.0])},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: pack_doubles([1.0, 0.0])})
                self.assertEqual((m.zf, m.pf, m.cf), (True, False, False))


if __name__ == "__main__":
    unittest.main()
