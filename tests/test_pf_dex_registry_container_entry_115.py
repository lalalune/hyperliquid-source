import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / f'{name}.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ParityFlagTest(unittest.TestCase):
    def machine(self, mod):
        return mod.Machine(type('Img', (), {'reloc': {}})(), set(), {}, {}, set())

    def check(self, mod):
        # PF is the even parity of the low result byte; JP (cc 10) reads it,
        # JNP (cc 11) is its negation. 0x03 has two bits set -> PF=1.
        m = self.machine(mod)
        m.alu('add', 1, 2, 1)
        self.assertEqual((m.pf, m.cond(10), m.cond(11)), (True, True, False))
        # 0x01 has one bit set -> PF=0, even at wider operand sizes: only
        # the low byte counts, so 0x100 (low byte 0x00) sets PF again.
        m.alu('add', 0, 1, 4)
        self.assertEqual((m.pf, m.cond(10), m.cond(11)), (False, False, True))
        m.alu('add', 0xFF, 1, 4)
        self.assertEqual((m.pf, m.cond(10), m.cond(11)), (True, True, False))
        # Logic ops and cmp/test define PF the same way.
        m.alu('xor', 0xFF, 0x0F, 1)  # 0xF0: four bits -> PF=1
        self.assertEqual(m.pf, True)
        m.alu('test', 0x07, 0xFF, 1)  # 0x07: three bits -> PF=0
        self.assertEqual(m.pf, False)
        m.alu('cmp', 5, 2, 1)  # 0x03 -> PF=1
        self.assertEqual(m.pf, True)

    def test_container_writers(self):
        self.check(load('dex_registry_container_writers_115'))

    def test_entry_stages(self):
        self.check(load('dex_registry_entry_stages_115'))


if __name__ == '__main__':
    unittest.main()
