import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
TOOLS = ('re015_rmp_vecdeque_u64', 're015_signed_action_rmp')
FILES = {'re015_rmp_vecdeque_u64': 're015_rmp_vecdeque_u64_115.py', 're015_signed_action_rmp': 're015_signed_action_rmp_115.py'}
CODES = {'re015_rmp_vecdeque_u64': (b'H\xf7\xe2', b'H\xf7\xea', b'Hk\xc2\x03'), 're015_signed_action_rmp': (b'\xf6\xe2', b'\xf6\xea', b'H\xf7\xe2', b'Hk\xc2\x03')}
HALT = {t: (4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15) for t in TOOLS}


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / FILES[name])
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Image:
    def code(self, va, n):
        return bytes(n)


def machine(mod, code):
    override = {0x1000 + i: b for i, b in enumerate(code)}
    m = mod.Machine(_Image(), override)
    m.regs[0] = 3
    m.regs[2] = 4
    m.sf = m.zf = m.pf = True  # stale definite values
    return m


class MulImulUndefSfZfPfTests(unittest.TestCase):
    def check(self, name):
        mod = load(name)
        # mul/imul one-operand (48 f7 e2 / 48 f7 ea, or byte f6 e2 / f6 ea
        # where modelled) and imul rax, rdx, 3 (48 6b c2 03): SF/ZF/PF are
        # architecturally undefined after mul/imul, so they must be poisoned
        # to None and SF/ZF/PF-reading condition codes must halt instead of
        # consuming stale values.
        for code in CODES[name]:
            m = machine(mod, code)
            m.step(0x1000)
            self.assertIsNone(m.sf, code.hex())
            self.assertIsNone(m.zf, code.hex())
            self.assertIsNone(m.pf, code.hex())
            for cc in HALT[name]:
                with self.assertRaises(mod.ToolError, msg=f"{code.hex()} cc={cc}"):
                    m.cond(cc, 0x1000)
            for cc in (0, 1, 2, 3):  # CF/OF stay defined
                self.assertIsInstance(m.cond(cc, 0x1000), bool)
        # A following cmp rax, rax (48 39 c0) redefines SF/ZF/PF.
        m = machine(mod, bytes.fromhex('48f7e2'))
        m.step(0x1000)
        m.override = {0x2000 + i: b for i, b in enumerate(bytes.fromhex('4839c0'))}
        m.cache = {}
        m.step(0x2000)
        self.assertEqual((m.sf, m.zf), (False, True))
        self.assertIsInstance(m.cond(4, 0x2000), bool)

    def test_a(self):
        self.check(TOOLS[0])

    def test_b(self):
        self.check(TOOLS[1])


if __name__ == "__main__":
    unittest.main()
