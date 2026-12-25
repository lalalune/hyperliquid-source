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

MODULES = ['vault_withdraw_gate_115', 'transport_registry_map_115']

class ShldByClTests(unittest.TestCase):
    def test_shld_by_cl(self):
        for name in MODULES:
            mod = load(name)
            # 0f a5 d0: shld eax, edx, cl
            row, m = run(mod, [0x0F, 0xA5, 0xD0],
                         {0: 0x80000000, 2: 0xFFFFFFFF, 1: 1})
            self.assertEqual(row.op, "shld", name)
            self.assertEqual(m.regs[0], 0x00000001, name)
            self.assertTrue(m.cf, name)

    def test_shld_imm8_and_shrd_by_cl_unchanged(self):
        for name in MODULES:
            mod = load(name)
            row, m = run(mod, [0x0F, 0xA4, 0xD0, 0x01],
                         {0: 0x80000000, 2: 0xFFFFFFFF})
            self.assertEqual((row.op, m.regs[0], m.cf),
                             ("shld", 0x00000001, True), name)
            row, m = run(mod, [0x0F, 0xAD, 0xD0],
                         {0: 0x00000001, 2: 0x00000001, 1: 1})
            self.assertEqual((row.op, m.regs[0], m.cf),
                             ("shrd", 0x80000000, True), name)


if __name__ == "__main__":
    unittest.main()
