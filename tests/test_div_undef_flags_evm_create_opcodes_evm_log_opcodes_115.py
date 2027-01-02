import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
FILES = {"evm_create_opcodes": "evm_create_opcodes_115.py",
         "evm_log_opcodes": "evm_log_opcodes_115.py"}


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / FILES[name])
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Image:
    def __init__(self, code):
        self._code = code

    def code(self, va, n):
        return self._code + bytes(16)


def machine(mod, hexcode):
    m = object.__new__(mod.Machine)
    m.regs = [0] * 16
    m.regs[0], m.regs[1] = 12, 4  # rax dividend, rcx divisor
    m.cache, m.override = {}, {}
    m.image = Image(bytes.fromhex(hexcode))
    m.cf = m.of = m.sf = m.zf = m.pf = True  # stale definite values
    return m


class DivUndefFlagsTests(unittest.TestCase):
    def check(self, name):
        # CF/OF/SF/ZF/PF are architecturally undefined after div: they
        # must be poisoned to None and every modelled condition code
        # must fail instead of consuming stale values (12-15 already
        # fail as unsupported in both tools).
        mod = load(name)
        for hexcode in ("48f7f1", "f7f1"):  # div rcx / div ecx
            m = machine(mod, hexcode)
            m.step(0x1000)
            self.assertEqual((m.cf, m.of, m.sf, m.zf, m.pf),
                             (None, None, None, None, None), hexcode)
            for cc in range(16):
                with self.assertRaises(mod.ToolError, msg=f"{hexcode} cc={cc}"):
                    m.cond(cc, 0x1000)
        # A following cmp rax, rax (48 39 c0) redefines all flags.
        m = machine(mod, "48f7f1")
        m.step(0x1000)
        m.image = Image(bytes.fromhex("4839c0"))
        m.cache = {}
        m.step(0x1000)
        self.assertEqual((m.cf, m.of, m.sf, m.zf, m.pf),
                         (False, False, False, True, True))
        self.assertTrue(m.cond(4, 0x1000))

    def test_evm_create_opcodes(self):
        self.check("evm_create_opcodes")

    def test_evm_log_opcodes(self):
        self.check("evm_log_opcodes")


if __name__ == "__main__":
    unittest.main()
