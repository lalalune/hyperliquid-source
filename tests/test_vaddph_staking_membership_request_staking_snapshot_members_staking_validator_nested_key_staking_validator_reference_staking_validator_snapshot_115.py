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


# dest xmm1, first source xmm2 (vvvv), second source xmm3.
CASES = {'vaddph': [0x62, 0xF5, 0x6C, 0x08, 0x58, 0xCB],
         'vmulph': [0x62, 0xF5, 0x6C, 0x08, 0x59, 0xCB],
         'vsubph': [0x62, 0xF5, 0x6C, 0x08, 0x5C, 0xCB],
         'vminph': [0x62, 0xF5, 0x6C, 0x08, 0x5D, 0xCB],
         'vdivph': [0x62, 0xF5, 0x6C, 0x08, 0x5E, 0xCB],
         'vmaxph': [0x62, 0xF5, 0x6C, 0x08, 0x5F, 0xCB]}


def packh(lanes):
    return sum(struct.unpack("<H", struct.pack("<e", v))[0] << (16 * i)
               for i, v in enumerate(lanes))


def lanesh(value):
    return [struct.unpack("<e", struct.pack(
        "<H", (value >> (16 * i)) & 0xFFFF))[0] for i in range(8)]


class Fp16Tests(unittest.TestCase):
    def test_decode(self):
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
                # Extended dest/first/second registers.
                row = dec(mod, [0x62, 0x55, 0x2C, 0x08, 0x58, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                # Memory operand and disp8 scaled by 16.
                row = dec(mod, [0x62, 0xF5, 0x6C, 0x08, 0x58, 0x08])
                self.assertEqual(row.b, ("m", 0, None, 1, 0, False))
                row = dec(mod, [0x62, 0xF5, 0x6C, 0x08, 0x58,
                                0x48, 0x04])
                self.assertEqual(row.b, ("m", 0, None, 1, 64, False))
                # Masked, zeroing, broadcast, 256-bit, wrong
                # pp, wrong mm, W=1, U=0 (vaddps encoding),
                # and registers above xmm15 are rejected.
                for raw in ([0x62, 0xF5, 0x6C, 0x09, 0x58, 0xCB],
                            [0x62, 0xF5, 0x6C, 0x88, 0x58, 0xCB],
                            [0x62, 0xF5, 0x6C, 0x18, 0x58, 0xCB],
                            [0x62, 0xF5, 0x6C, 0x28, 0x58, 0xCB],
                            [0x62, 0xF5, 0x6D, 0x08, 0x58, 0xCB],
                            [0x62, 0xF6, 0x6C, 0x08, 0x58, 0xCB],
                            [0x62, 0xEC, 0x6C, 0x08, 0x58, 0xCB],
                            [0x62, 0xF5, 0x68, 0x08, 0x58, 0xCB],
                            [0x62, 0xE5, 0x6C, 0x08, 0x58, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        inf = float("inf")
        a = [1.5, 2.0, -3.0, 0.5, 100.0, 0.0, -0.0, 4.0]
        b = [0.5, 4.0, 1.0, 0.25, 2.0, 0.0, 0.0, -2.0]
        expect = {
            'vaddph': [2.0, 6.0, -2.0, 0.75, 102.0, 0.0, 0.0, 2.0],
            'vsubph': [1.0, -2.0, -4.0, 0.25, 98.0, 0.0, -0.0, 6.0],
            'vmulph': [0.75, 8.0, -3.0, 0.125, 200.0, 0.0, -0.0, -8.0],
            'vmaxph': [1.5, 4.0, 1.0, 0.5, 100.0, 0.0, -0.0, 4.0],
            'vminph': [0.5, 2.0, -3.0, 0.25, 2.0, 0.0, -0.0, -2.0],
        }
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, want in expect.items():
                    m = run(mod, CASES[op], {2: packh(a), 3: packh(b)})
                    self.assertEqual(m.xmm[1], packh(want), op)
                # Division: exact lanes, x/0 = inf, 0/0 and
                # inf/inf = indefinite QNaN 0xFE00.
                m = run(mod, CASES['vdivph'],
                        {2: packh([3.0, 1.0, 0.0, inf, -1.0, 1.0, 2.0, 2.0]),
                         3: packh([2.0, 0.0, 0.0, inf, 0.0, -0.0, 4.0, 0.5])})
                self.assertEqual(m.xmm[1] & 0xFFFF, packh([1.5]) & 0xFFFF)
                self.assertEqual((m.xmm[1] >> 16) & 0xFFFF, 0x7C00)
                self.assertEqual((m.xmm[1] >> 32) & 0xFFFF, 0xFE00)
                self.assertEqual((m.xmm[1] >> 48) & 0xFFFF, 0xFE00)
                self.assertEqual((m.xmm[1] >> 64) & 0xFFFF, 0xFC00)
                self.assertEqual((m.xmm[1] >> 80) & 0xFFFF, 0xFC00)
                # Rounding to nearest even at half precision:
                # 1 + 2^-11 is the midpoint, rounds to 1.0;
                # 1 + 3*2^-11 rounds to 1 + 2^-9.
                m = run(mod, CASES['vaddph'],
                        {2: packh([1.0, 1.0] + [0.0] * 6),
                         3: packh([2 ** -11, 3 * 2 ** -11] + [0.0] * 6)})
                self.assertEqual(lanesh(m.xmm[1])[:2], [1.0, 1.0 + 2 ** -9])
                # Overflow to inf, NaN quieted with payload,
                # max/min return second source on NaN.
                m = run(mod, CASES['vmulph'],
                        {2: packh([60000.0] + [0.0] * 7),
                         3: packh([2.0] + [0.0] * 7)})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0x7C00)
                snan = 0x7D00  # signaling NaN, payload 0x100
                m = run(mod, CASES['vaddph'],
                        {2: snan, 3: packh([1.0] + [0.0] * 7)})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0x7F00)
                m = run(mod, CASES['vmaxph'],
                        {2: snan, 3: packh([1.0] + [0.0] * 7)})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0x3C00)
                m = run(mod, CASES['vminph'],
                        {2: packh([1.0] + [0.0] * 7), 3: snan})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0x7F00)
                # Second source from memory at [rax+64].
                m = run(mod, [0x62, 0xF5, 0x6C, 0x08, 0x58, 0x48, 0x04],
                        {2: packh(a)}, {0: 0x1000}, {0x1040: packh(b)})
                self.assertEqual(m.xmm[1], packh(expect['vaddph']))

if __name__ == "__main__":
    unittest.main()
