import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda *a: []))
sys.modules.setdefault("fde_extents", types.SimpleNamespace(eh_frame_records=lambda *a: []))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run(mod, raw, regs):
    data = bytes(raw).ljust(16, b"\x90")
    row = mod.decode(lambda va, n: data[va:va + n], 0)
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    for index, value in regs.items():
        machine.regs[index] = value
    machine.step(row)
    return row, machine

MODULES = ['re007_oracle_sum_115', 're8_quorum_count115', 'evm_keccak_ripemd_115', 'order_price_shape_115', 'quantities_dispatch115']

class BitTestTests(unittest.TestCase):
    def test_register_forms(self):
        for name in MODULES:
            mod = load(name)
            # 0f a3 c8: bt eax, ecx -- CF from bit, dest unchanged
            row, m = run(mod, [0x0F, 0xA3, 0xC8], {0: 0x4, 1: 2})
            self.assertEqual((row.op, m.regs[0], m.cf), ("bt", 0x4, True), name)
            # 0f b3 c8: btr eax, ecx -- clears the bit
            row, m = run(mod, [0x0F, 0xB3, 0xC8], {0: 0xF, 1: 3})
            self.assertEqual((row.op, m.regs[0], m.cf), ("btr", 0x7, True), name)
            # 0f bb c8: btc eax, ecx -- toggles the bit
            row, m = run(mod, [0x0F, 0xBB, 0xC8], {0: 0x0, 1: 3})
            self.assertEqual((row.op, m.regs[0], m.cf), ("btc", 0x8, False), name)

    def test_immediate_forms(self):
        cases = [
            ([0x0F, 0xBA, 0xE0, 0x03], 0x8, 0x8, True),   # bt eax, 3
            ([0x0F, 0xBA, 0xE8, 0x03], 0x0, 0x8, False),  # bts eax, 3
            ([0x0F, 0xBA, 0xF0, 0x03], 0xF, 0x7, True),   # btr eax, 3
            ([0x0F, 0xBA, 0xF8, 0x03], 0x8, 0x0, True),   # btc eax, 3
        ]
        for name in MODULES:
            mod = load(name)
            for raw, value, expected, cf in cases:
                row, m = run(mod, raw, {0: value})
                self.assertEqual((m.regs[0], m.cf), (expected, cf), (name, raw))


if __name__ == "__main__":
    unittest.main()
