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


# dest xmm1, SRC1 xmm2 (vvvv), r/m xmm3, imm8
CASES = {'valignd': [0x62, 0xF3, 0x6D, 0x08, 0x03, 0xCB, 0x01],
         'valignq': [0x62, 0xF3, 0xED, 0x08, 0x03, 0xCB, 0x01]}


def dwords(a, b, c, d):
    return a | b << 32 | c << 64 | d << 96


def qwords(lo, hi):
    return hi << 64 | lo


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.cc, 2)
                    self.assertEqual(row.target, 1)
                    self.assertEqual(row.size, 7)
                    # L'L!=00, pp!=66, mm!=0F3A, writemask,
                    # zeroing, broadcast and R'/V' extension
                    # are not modelled.
                    for bad in ([0x62, 0xF3, raw[2], 0x28, 0x03, 0xCB, 0x01],
                                [0x62, 0xF3, raw[2] & 0xFC, 0x08, 0x03, 0xCB, 0x01],
                                [0x62, 0xF2, raw[2], 0x08, 0x03, 0xCB, 0x01],
                                [0x62, 0xF3, raw[2], 0x0A, 0x03, 0xCB, 0x01],
                                [0x62, 0xF3, raw[2], 0x88, 0x03, 0xCB, 0x01],
                                [0x62, 0xF3, raw[2], 0x18, 0x03, 0xCB, 0x01],
                                [0x62, 0xF3, raw[2], 0x00, 0x03, 0xCB, 0x01],
                                [0x62, 0xE3, raw[2], 0x08, 0x03, 0xCB, 0x01]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0x53, 0x2D, 0x08, 0x03, 0xCB, 0x05])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.b, ("x", 11))
                self.assertEqual(row.cc, 10)
                self.assertEqual(row.target, 5)
                row = dec(mod, [0x62, 0xF3, 0xED, 0x08, 0x03, 0x08, 0x03])
                self.assertEqual(row.b[0], "m")

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # valignd imm1: SRC2 lanes 2,3,4 then SRC1 lane 11.
                m = run(mod, CASES["valignd"],
                        {1: 0, 2: dwords(11, 22, 33, 44),
                         3: dwords(1, 2, 3, 4)})
                self.assertEqual(m.xmm[1], dwords(2, 3, 4, 11))
                # imm8 count wraps: imm5 == imm1, imm4 == imm0.
                raw = CASES["valignd"][:-1] + [5]
                m = run(mod, raw,
                        {1: 0, 2: dwords(11, 22, 33, 44),
                         3: dwords(1, 2, 3, 4)})
                self.assertEqual(m.xmm[1], dwords(2, 3, 4, 11))
                raw = CASES["valignd"][:-1] + [3]
                m = run(mod, raw,
                        {1: 0, 2: dwords(11, 22, 33, 44),
                         3: dwords(1, 2, 3, 4)})
                self.assertEqual(m.xmm[1], dwords(4, 11, 22, 33))
                # valignq imm1, and imm3 wraps to imm1.
                m = run(mod, CASES["valignq"],
                        {1: 0, 2: qwords(100, 200), 3: qwords(10, 20)})
                self.assertEqual(m.xmm[1], qwords(20, 100))
                raw = CASES["valignq"][:-1] + [2]
                m = run(mod, raw,
                        {1: 0, 2: qwords(100, 200), 3: qwords(10, 20)})
                self.assertEqual(m.xmm[1], qwords(10, 20))
                # Memory r/m form.
                m = run(mod, [0x62, 0xF3, 0xED, 0x08, 0x03, 0x08, 0x01],
                        {1: 0, 2: qwords(100, 200)}, {0: 0x1000},
                        {0x1000: qwords(10, 20)})
                self.assertEqual(m.xmm[1], qwords(20, 100))
                # Extended registers execute (imm5 wraps to 1).
                m = run(mod, [0x62, 0x53, 0x2D, 0x08, 0x03, 0xCB, 0x05],
                        {9: 0, 10: dwords(11, 22, 33, 44),
                         11: dwords(1, 2, 3, 4)})
                self.assertEqual(m.xmm[9], dwords(2, 3, 4, 11))

if __name__ == "__main__":
    unittest.main()
