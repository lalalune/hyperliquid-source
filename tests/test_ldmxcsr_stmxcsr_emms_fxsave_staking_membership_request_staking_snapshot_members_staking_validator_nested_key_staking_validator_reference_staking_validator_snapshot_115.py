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


class MxcsrTests(unittest.TestCase):
    def test_decode(self):
        cases = {"fxsave": [0x0F, 0xAE, 0x00], "fxrstor": [0x0F, 0xAE, 0x08],
                 "ldmxcsr": [0x0F, 0xAE, 0x10], "stmxcsr": [0x0F, 0xAE, 0x18],
                 "emms": [0x0F, 0x77]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x0F, 0xAE, 0x10], {}, regs={0: 0x4000})
                # memory was zero, so MXCSR loaded 0; store it back out
                m.memory.write(0x4000, 4, 0x7F80)
                m.step(dec(mod, [0x0F, 0xAE, 0x10]))       # ldmxcsr [rax]
                m.regs[0] = 0x4100
                m.step(dec(mod, [0x0F, 0xAE, 0x18]))       # stmxcsr [rax]
                self.assertEqual(m.memory.read(0x4100, 4), 0x7F80)
                # fxsave [rax]: MXCSR at +24, XMM0 at +160
                m.xmm[0] = 0x112233445566778899AABBCCDDEEFF00
                m.regs[0] = 0x5000
                m.step(dec(mod, [0x0F, 0xAE, 0x00]))
                self.assertEqual(m.memory.read(0x5018, 4), 0x7F80)
                self.assertEqual(m.memory.read(0x50A0, 16), m.xmm[0])
                self.assertEqual(m.memory.read(0x5000, 8), 0)
                # fxrstor restores XMM and MXCSR
                m.xmm[0] = 0
                m.step(dec(mod, [0x0F, 0xAE, 0x08]))
                self.assertEqual(m.xmm[0],
                                 0x112233445566778899AABBCCDDEEFF00)
                m.step(dec(mod, [0x0F, 0x77]))             # emms: no-op
                self.assertEqual(m.xmm[0],
                                 0x112233445566778899AABBCCDDEEFF00)

    def test_register_operand_rejected(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0x0F, 0xAE, 0xD0])           # ldmxcsr eax

if __name__ == "__main__":
    unittest.main()
