"""imul3 CF/OF for prune_user_states/bole_index_writer (#115)."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

# The tools import the shared ELF parsers at module level; the flag
# handler under test needs neither, so stub them before loading.
for _name, _attrs in (("elf_index", ("sections",)), ("fde_extents", ("eh_frame_records",))):
    _stub = types.ModuleType(_name)
    for _attr in _attrs:
        setattr(_stub, _attr, lambda *args, **kwargs: None)
    sys.modules.setdefault(_name, _stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PRUNE = load("prune_user_states_115")
BOLE = load("bole_index_writer_115")


def machine(module):
    m = module.Machine.__new__(module.Machine)
    m.regs = [0] * 16
    m.cf = m.of = None  # sentinel: handler must set them
    m.zf = m.sf = m.pf = False
    return m


class Imul3FlagsTest(unittest.TestCase):
    def imul3(self, module, left, target, width=4):
        m = machine(module)
        m.regs[module.RBX] = left
        m.step(module.Insn(0, 1, "imul3", ("r", module.RAX), ("r", module.RBX), width, target=target))
        return m

    def check(self, module):
        m = self.imul3(module, 0x40000000, 4)  # signed overflow
        self.assertEqual(m.regs[module.RAX] & 0xFFFFFFFF, 0)
        self.assertIs(m.cf, True)
        self.assertIs(m.of, True)
        m = self.imul3(module, 3, -2)
        self.assertEqual(m.regs[module.RAX] & 0xFFFFFFFF, 0xFFFFFFFA)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        m = self.imul3(module, 0xFFFFFFFF, -1)  # -1 * -1 fits signed
        self.assertEqual(m.regs[module.RAX] & 0xFFFFFFFF, 1)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        m = self.imul3(module, 0x80000000, 1)  # INT_MIN fits
        self.assertEqual(m.regs[module.RAX] & 0xFFFFFFFF, 0x80000000)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        m = self.imul3(module, 0x80000000, -1)  # INT_MIN * -1 overflows
        self.assertIs(m.cf, True)
        self.assertIs(m.of, True)
        # 64-bit width: overflow past signed 64, and a fitting negative.
        m = self.imul3(module, 1 << 62, 4, width=8)
        self.assertIs(m.cf, True)
        self.assertIs(m.of, True)
        m = self.imul3(module, (1 << 64) - 3, 2, width=8)  # -3 * 2 fits
        self.assertEqual(m.regs[module.RAX], (1 << 64) - 6)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)

    def test_prune_user_states(self):
        self.check(PRUNE)

    def test_bole_index_writer(self):
        self.check(BOLE)


if __name__ == "__main__":
    unittest.main()
