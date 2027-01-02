import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
TOOLS = ('gas_auction_price', 'bole_index_writer')
FILES = {'gas_auction_price': 'gas_auction_price.py', 'bole_index_writer': 'bole_index_writer_115.py'}
# mul rdx (48 f7 e2), imul rdx (48 f7 ea), mul dl (f6 e2), imul dl (f6 ea),
# imul rax, rdx, 3 (48 6b c2 03), imul rax, rdx (48 0f af c2)
CODES = ("48f7e2", "48f7ea", "f6e2", "f6ea", "486bc203", "480fafc2")


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / FILES[name])
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def machine(mod):
    m = object.__new__(mod.Machine)
    m.regs = [0] * 16
    m.regs[0] = 3  # rax
    m.regs[2] = 4  # rdx
    m.cf = m.of = False
    m.sf = m.zf = m.pf = True  # stale definite values
    return m


def step(mod, m, hexcode):
    code = bytes.fromhex(hexcode)
    row = mod.decode(lambda va, n: code + bytes(16), 0x1000)
    return m.step(row)


class MulImulUndefSfZfPfTests(unittest.TestCase):
    def check(self, name):
        mod = load(name)
        # SF/ZF/PF are architecturally undefined after mul/imul (only CF/OF
        # are defined): they must be poisoned to None and SF/ZF/PF-reading
        # raw condition codes 4-15 must halt instead of consuming stale
        # values (PF codes 10-11 were already guarded).
        for hexcode in CODES:
            m = machine(mod)
            step(mod, m, hexcode)
            self.assertIsNone(m.sf, hexcode)
            self.assertIsNone(m.zf, hexcode)
            self.assertIsNone(m.pf, hexcode)
            for cc in range(4, 16):
                with self.assertRaises(mod.Halt, msg=f"{hexcode} cc={cc}"):
                    m.condition(cc)
            for cc in (0, 1, 2, 3):  # CF/OF stay defined
                self.assertIsInstance(m.condition(cc), bool)
            try:
                step(mod, m, "9c")  # pushf must not read undefined flags
            except mod.Halt:
                pass
            except Exception as exc:  # pushf not decoded/modelled in this tool
                self.assertEqual(type(exc).__name__, "EvidenceError")
            else:
                self.fail(f"{hexcode} pushf read undefined flags")
        # A following cmp rax, rax (48 39 c0) redefines SF/ZF/PF.
        m = machine(mod)
        step(mod, m, "48f7e2")
        step(mod, m, "4839c0")
        self.assertEqual((m.sf, m.zf, m.pf), (False, True, True))
        self.assertIsInstance(m.condition(4), bool)

    def test_a(self):
        self.check(TOOLS[0])

    def test_b(self):
        self.check(TOOLS[1])


if __name__ == "__main__":
    unittest.main()
