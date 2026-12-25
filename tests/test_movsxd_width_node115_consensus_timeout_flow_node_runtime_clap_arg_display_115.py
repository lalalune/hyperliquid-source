import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_consensus_timeout_flow  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402

MODS = (node115_consensus_timeout_flow, node_runtime_clap_arg_display_115)


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, regs):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.intercepts = {}
    for index, value in regs.items():
        machine.regs[index] = value
    machine.step(dec(mod, raw))
    return machine.regs


class MovsxdWidthTests(unittest.TestCase):
    def test_32bit_form_decodes_and_zero_extends(self):
        for mod in MODS:
            ins = dec(mod, [0x63, 0xC1])
            self.assertEqual((ins.op, ins.a, ins.b, ins.width, ins.size),
                             ("movsxd", ("r", 0), ("r", 1), 4, 2))
            regs = run(mod, [0x63, 0xC1],
                       {0: 0x1122334455667788, 1: 0xDEADBEEF80000001})
            self.assertEqual(regs[0], 0x0000000080000001)

    def test_16bit_form_decodes_and_preserves_upper_bits(self):
        for mod in MODS:
            ins = dec(mod, [0x66, 0x63, 0xC1])
            self.assertEqual((ins.op, ins.width, ins.size), ("movsxd", 2, 3))
            regs = run(mod, [0x66, 0x63, 0xC1],
                       {0: 0x1122334455667788, 1: 0xDEADBEEF80000001})
            self.assertEqual(regs[0], 0x1122334455660001)

    def test_rex_without_w_still_decodes_32bit_form(self):
        for mod in MODS:
            ins = dec(mod, [0x44, 0x63, 0xC1])
            self.assertEqual((ins.op, ins.a, ins.width, ins.size),
                             ("movsxd", ("r", 8), 4, 3))
            regs = run(mod, [0x44, 0x63, 0xC1],
                       {8: 0x1122334455667788, 1: 0xDEADBEEF80000001})
            self.assertEqual(regs[8], 0x0000000080000001)

    def test_rex_w_form_unchanged_sign_extends(self):
        for mod in MODS:
            for raw in ([0x48, 0x63, 0xC1], [0x66, 0x48, 0x63, 0xC1]):
                ins = dec(mod, raw)
                self.assertEqual((ins.op, ins.width, ins.size),
                                 ("movsxd", 8, len(raw)))
                regs = run(mod, raw,
                           {0: 0x1122334455667788, 1: 0x0000000080000001})
                self.assertEqual(regs[0], 0xFFFFFFFF80000001)


if __name__ == "__main__":
    unittest.main()
