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
CASES = {'pextrw': ([102, 15, 197, 193, 3], 0, 41538929472669872949128256741839121, 0), 'movbe': ([15, 56, 240, 0], 0, 0, 0), 'movbest': ([15, 56, 241, 0], 0, 0, 0)}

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


class MovbePextrwTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: before, 1: source})
                    self.assertEqual(m.xmm[0], after)

    def test_movbe_pextrw_values(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                src = sum(w << (16 * i) for i, w in enumerate(
                    [0x1111, 0x2222, 0x3333, 0x4444, 5, 6, 7, 8]))
                m = run(mod, [0x66, 0x0F, 0xC5, 0xC1, 0x03], {0: 0, 1: src})
                self.assertEqual(m.regs[0], 0x4444)
                # movbe load: memory [rax]=01 02 03 04 -> eax 0x01020304
                m = run(mod, [0x0F, 0x38, 0xF0, 0x01], {0: 0, 1: 0},
                        regs={1: 0x2000})
                m.memory.write(0x2000, 4, 0x04030201)
                m.step(dec(mod, [0x0F, 0x38, 0xF0, 0x01]))
                self.assertEqual(m.regs[0], 0x01020304)
                # movbe store: eax 0x01020304 -> memory bytes 01 02 03 04
                m = run(mod, [0x0F, 0x38, 0xF1, 0x01], {0: 0, 1: 0},
                        regs={0: 0x01020304, 1: 0x2000})
                self.assertEqual(m.memory.read(0x2000, 4), 0x04030201)

if __name__ == "__main__":
    unittest.main()
