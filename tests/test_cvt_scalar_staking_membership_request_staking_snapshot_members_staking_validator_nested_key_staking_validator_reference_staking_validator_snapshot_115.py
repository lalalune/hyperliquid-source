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


def run(mod, raw, xmm, regs=None):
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
    machine.step(dec(mod, raw))
    return machine


class CvtScalarTests(unittest.TestCase):
    def test_cvtsi2ss_sd(self):
        # Expected values verified on SSE hardware.
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                ins = dec(mod, [0xF3, 0x0F, 0x2A, 0xC1])
                self.assertEqual(ins.op, "cvtsi2ss")
                m = run(mod, [0xF3, 0x0F, 0x2A, 0xC1],
                        {0: 0x41100000411000004110000041100000},
                        {1: (-3) & 0xFFFFFFFF})
                self.assertEqual(m.xmm[0], 0x411000004110000041100000C0400000)
                ins = dec(mod, [0xF2, 0x0F, 0x2A, 0xC1])
                self.assertEqual(ins.op, "cvtsi2sd")
                m = run(mod, [0xF2, 0x0F, 0x2A, 0xC1],
                        {0: 0x40220000000000004022000000000000},
                        {1: (-3) & 0xFFFFFFFF})
                self.assertEqual(m.xmm[0], 0x4022000000000000C008000000000000)

    def test_cvt_to_si(self):
        cases = {
            "cvtss2si": ([0xF3, 0x0F, 0x2D, 0xC9], 0x40200000, 2),
            "cvtsd2si": ([0xF2, 0x0F, 0x2D, 0xC9], 0x4004000000000000, 2),
            "cvttss2si": ([0xF3, 0x0F, 0x2C, 0xC9], 0xc0200000,
                          (-2) & 0xFFFFFFFF),
            "cvttsd2si": ([0xF2, 0x0F, 0x2C, 0xC9], 0xc004000000000000,
                          (-2) & 0xFFFFFFFF),
        }
        for op, (raw, src, expected) in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual(ins.op, op)
                    m = run(mod, raw, {1: src})
                    self.assertEqual(m.regs[1], expected)

    def test_cvtss2si_64bit_and_memory(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0xF3, 0x48, 0x0F, 0x2D, 0xC9],
                        {1: 0xc0200000})
                self.assertEqual(m.regs[1], (1 << 64) - 2)
                machine = run(mod, [0xF3, 0x0F, 0x2D, 0x08], {},
                              {0: 0x1000})
                machine.memory.write(0x1000, 4, 0x40200000)
                machine.step(dec(mod, [0xF3, 0x0F, 0x2D, 0x08]))
                self.assertEqual(machine.regs[1], 2)

if __name__ == "__main__":
    unittest.main()
