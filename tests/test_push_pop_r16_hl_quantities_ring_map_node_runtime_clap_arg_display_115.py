import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hl_quantities_ring_map_115  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402

MODS = (hl_quantities_ring_map_115, node_runtime_clap_arg_display_115,)


class FakeMemory:
    def __init__(self):
        self.mem = {}

    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, regs, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    if mem:
        machine.memory.mem.update(mem)
    for index, value in regs.items():
        machine.regs[index] = value
    machine.step(dec(mod, raw))
    return machine


class PushPopR16Tests(unittest.TestCase):
    def test_push_r16_moves_rsp_by_two(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                ins = dec(mod, [0x66, 0x50])
                self.assertEqual((ins.op, ins.a, ins.width, ins.size),
                                 ("push", ("r", 0), 2, 2))
                m = run(mod, [0x66, 0x50], {0: 0x1122334455661234, 4: 0x1000})
                self.assertEqual(m.regs[4], 0xFFE)
                self.assertEqual(m.memory.read(0xFFE, 2), 0x1234)
                self.assertNotIn(0xFF8, m.memory.mem)

    def test_pop_r16_moves_rsp_by_two_and_preserves_upper(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                ins = dec(mod, [0x66, 0x58])
                self.assertEqual((ins.op, ins.width, ins.size), ("pop", 2, 2))
                m = run(mod, [0x66, 0x58],
                        {0: 0xAAAAAAAAAAAAAAAA, 4: 0xFFE},
                        mem={0xFFE: 0x34, 0xFFF: 0x12})
                self.assertEqual(m.regs[4], 0x1000)
                self.assertEqual(m.regs[0], 0xAAAAAAAAAAAA1234)

    def test_push_pop_rsp_r16_ordering(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x66, 0x54], {4: 0x1000})
                self.assertEqual(m.regs[4], 0xFFE)
                self.assertEqual(m.memory.read(0xFFE, 2), 0x1000)
                m = run(mod, [0x66, 0x5C], {4: 0xAAAAAAAAAAAA0FFE},
                        mem={0xAAAAAAAAAAAA0FFE: 0x34,
                              0xAAAAAAAAAAAA0FFF: 0x12})
                self.assertEqual(m.regs[4], 0xAAAAAAAAAAAA1234)

    def test_push_pop_r64_unchanged_and_rex_w_wins(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x50], {0: 0x1122334455667788, 4: 0x1000})
                self.assertEqual(m.regs[4], 0xFF8)
                self.assertEqual(m.memory.read(0xFF8, 8), 0x1122334455667788)
                ins = dec(mod, [0x66, 0x48, 0x50])
                self.assertEqual((ins.op, ins.width, ins.size), ("push", 8, 3))


if __name__ == "__main__":
    unittest.main()
