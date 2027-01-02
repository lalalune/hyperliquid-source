import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
TOOLS = ('twap_advance', 'twap_finish')
FILES = {t: t + "_115.py" for t in TOOLS}
# div rcx (48 f7 f1), div cl (f6 f1), idiv rcx (48 f7 f9), idiv cl (f6 f9)
CODES = ('48f7f1', 'f6f1', '48f7f9', 'f6f9')


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / FILES[name])
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def machine(mod):
    m = object.__new__(mod.Machine)
    m.regs = [0] * 16
    m.regs[0] = 12  # rax dividend
    m.regs[1] = 4   # rcx divisor
    m.cf = m.of = m.sf = m.zf = m.pf = True  # stale definite values
    return m


def step(mod, m, hexcode):
    code = bytes.fromhex(hexcode)
    row = mod.decode(lambda va, n: code + bytes(16), 0x1000)
    return m.step(row)


class DivUndefFlagsTests(unittest.TestCase):
    def check(self, name):
        mod = load(name)
        # CF/OF/SF/ZF/PF are architecturally undefined after div/idiv:
        # they must be poisoned to None and every raw condition code
        # 0-15 must halt instead of consuming stale values (PF codes
        # 10-11 were already guarded).
        for hexcode in CODES:
            m = machine(mod)
            step(mod, m, hexcode)
            self.assertIsNone(m.cf, hexcode)
            self.assertIsNone(m.of, hexcode)
            self.assertIsNone(m.sf, hexcode)
            self.assertIsNone(m.zf, hexcode)
            self.assertIsNone(m.pf, hexcode)
            for cc in range(16):
                with self.assertRaises(mod.Halt, msg=f"{hexcode} cc={cc}"):
                    m.condition(cc)
            with self.assertRaises(mod.Halt, msg=f"{hexcode} pushf"):
                step(mod, m, "9c")  # pushf must not read undefined flags
        # A following cmp rax, rax (48 39 c0) redefines all flags.
        m = machine(mod)
        step(mod, m, "48f7f1")
        step(mod, m, "4839c0")
        self.assertEqual((m.cf, m.of, m.sf, m.zf, m.pf),
                         (False, False, False, True, True))
        self.assertIsInstance(m.condition(4), bool)

    def test_a(self):
        self.check(TOOLS[0])

    def test_b(self):
        self.check(TOOLS[1])


if __name__ == "__main__":
    unittest.main()
