import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import fees_credit_caller_115  # noqa: E402
import hl_quantities_deploy_dispatch_115  # noqa: E402

MODS = (fees_credit_caller_115, hl_quantities_deploy_dispatch_115)


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, regs):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    for index, value in regs.items():
        machine.regs[index] = value
    machine.step(dec(mod, raw))
    return machine


class BitTestFormsTests(unittest.TestCase):
    def test_ba_imm8_forms(self):
        cases = [
            ([0x0F, 0xBA, 0xE0, 0x03], 0x8, 0x8, True),    # bt eax, 3
            ([0x0F, 0xBA, 0xE8, 0x03], 0x0, 0x8, False),   # bts eax, 3
            ([0x0F, 0xBA, 0xF0, 0x03], 0xF, 0x7, True),    # btr eax, 3
            ([0x0F, 0xBA, 0xF8, 0x03], 0x0, 0x8, False),   # btc eax, 3
            ([0x0F, 0xBA, 0xF8, 0x03], 0x8, 0x0, True),    # btc eax, 3
        ]
        for mod in MODS:
            for raw, value, expected, cf in cases:
                machine = run(mod, raw, {0: value})
                self.assertEqual(machine.regs[0], expected)
                self.assertEqual(machine.cf, cf)

    def test_register_forms(self):
        for mod in MODS:
            # bt eax, ecx: CF from bit, destination unchanged
            ins = dec(mod, [0x0F, 0xA3, 0xC8])
            self.assertEqual(ins.op, "bt")
            machine = run(mod, [0x0F, 0xA3, 0xC8], {0: 0x4, 1: 2})
            self.assertEqual((machine.regs[0], machine.cf), (0x4, True))
            # btr eax, ecx: clears the bit
            ins = dec(mod, [0x0F, 0xB3, 0xC8])
            self.assertEqual(ins.op, "btr")
            machine = run(mod, [0x0F, 0xB3, 0xC8], {0: 0xF, 1: 2})
            self.assertEqual((machine.regs[0], machine.cf), (0xB, True))
            # btc eax, ecx: complements the bit
            ins = dec(mod, [0x0F, 0xBB, 0xC8])
            self.assertEqual(ins.op, "btc")
            machine = run(mod, [0x0F, 0xBB, 0xC8], {0: 0x0, 1: 2})
            self.assertEqual((machine.regs[0], machine.cf), (0x4, False))

    def test_bts_register_unchanged(self):
        for mod in MODS:
            machine = run(mod, [0x0F, 0xAB, 0xC8], {0: 0x0, 1: 2})
            self.assertEqual((machine.regs[0], machine.cf), (0x4, False))


if __name__ == "__main__":
    unittest.main()
