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

MODULES = ['gas_auction_price', 'qty_map_entry_115', 'quantity_pass_x86_115', 'evm_blake2f_compress115']

class BsrZeroTests(unittest.TestCase):
    def test_bsr_zero_sets_zf_and_keeps_destination(self):
        for name in MODULES:
            mod = load(name)
            # 48 0f bd c1: bsr rax, rcx with rcx == 0
            row, m = run(mod, [0x48, 0x0F, 0xBD, 0xC1],
                         {0: 0x1122334455667788, 1: 0})
            self.assertEqual(row.op, "bsr", name)
            self.assertTrue(m.zf, name)
            self.assertEqual(m.regs[0], 0x1122334455667788, name)

    def test_bsr_zero_32bit_and_nonzero(self):
        for name in MODULES:
            mod = load(name)
            # 0f bd c1: bsr eax, ecx; ecx reads as zero
            row, m = run(mod, [0x0F, 0xBD, 0xC1],
                         {0: 0xAABBCCDD, 1: 0x100000000})
            self.assertTrue(m.zf, name)
            self.assertEqual(m.regs[0], 0xAABBCCDD, name)
            row, m = run(mod, [0x48, 0x0F, 0xBD, 0xC1], {0: 0, 1: 0x10})
            self.assertFalse(m.zf, name)
            self.assertEqual(m.regs[0], 4, name)


if __name__ == "__main__":
    unittest.main()
