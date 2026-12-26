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
CASES = {'psrld': ([102, 15, 114, 208, 3], 41362427191743139026751447860679676176, 0, 5170303359353811121211762183665500706), 'psllq': ([102, 15, 115, 240, 5], 41362427191743139026751447860679676176, 0, 302750569372965058429029021099025900032), 'pslldq': ([102, 15, 115, 248, 3], 41362427191743139026751447860679676176, 0, 37359105227967392397770570126187298816), 'psrldq': ([102, 15, 115, 216, 3], 41362427191743139026751447860679676176, 0, 2465392779811807812854733935635)}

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


class ImmShiftTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: before, 1: source})
                    self.assertEqual(m.xmm[0], after)

    def test_imm_shift_too_large(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw in ([0x66, 0x0F, 0x72, 0xD0, 32],
                            [0x66, 0x0F, 0x73, 0xF0, 64],
                            [0x66, 0x0F, 0x73, 0xF8, 16],
                            [0x66, 0x0F, 0x73, 0xD8, 16]):
                    m = run(mod, raw, {0: 41362427191743139026751447860679676176, 1: 0})
                    self.assertEqual(m.xmm[0], 0)

if __name__ == "__main__":
    unittest.main()
