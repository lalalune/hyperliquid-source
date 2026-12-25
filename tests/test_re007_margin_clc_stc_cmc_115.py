"""CLC/STC/CMC (F8/F9/F5) in the two re007 margin-mode interpreters (#115).

Both evaluators keep CF for the unsigned jb/jae/jbe/ja conditions but
rejected the three single-byte instructions that set, clear, and
complement CF, so a body seeding or inverting the carry flag before an
unsigned branch could not be evaluated at all.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
BASE = 0x1000
TOOLS = ("re007_margin_identifier_115", "re007_margin_mode_codec_115")


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeImage:
    def __init__(self, code):
        self._code = code
        self.cache = {}

    def read(self, va, n):
        chunk = self._code[va - BASE:va - BASE + n]
        return chunk + bytes(n - len(chunk))


class ClcStcCmcTest(unittest.TestCase):
    def run_code(self, mod, code, cf=False):
        m = mod.Machine(FakeImage(code), {})
        m.cf = cf
        m.zf = m.sf = m.of = True
        m.run(BASE)
        return m

    def test_set_clear_complement(self):
        for name in TOOLS:
            with self.subTest(tool=name):
                mod = load(name)
                # stc; ret / clc; ret / cmc; ret, from both carry states.
                self.assertTrue(self.run_code(mod, bytes([0xF9, 0xC3])).cf)
                self.assertFalse(self.run_code(mod, bytes([0xF8, 0xC3]), cf=True).cf)
                self.assertTrue(self.run_code(mod, bytes([0xF5, 0xC3])).cf)
                self.assertFalse(self.run_code(mod, bytes([0xF5, 0xC3]), cf=True).cf)
                # cmc; cmc is the identity, and only CF ever changes.
                m = self.run_code(mod, bytes([0xF5, 0xF5, 0xC3]), cf=True)
                self.assertTrue(m.cf)
                self.assertTrue(m.zf and m.sf and m.of)

    def test_carry_feeds_unsigned_branch(self):
        for name in TOOLS:
            with self.subTest(tool=name):
                mod = load(name)
                # stc; jb +6; mov eax,1; ret; mov eax,2; ret
                code = bytes([0xF9, 0x72, 0x06, 0xB8, 1, 0, 0, 0, 0xC3,
                              0xB8, 2, 0, 0, 0, 0xC3])
                self.assertEqual(self.run_code(mod, code).regs[0], 2)
                # clc; jae +6; mov eax,1; ret; mov eax,2; ret
                code = bytes([0xF8, 0x73, 0x06, 0xB8, 1, 0, 0, 0, 0xC3,
                              0xB8, 2, 0, 0, 0, 0xC3])
                self.assertEqual(self.run_code(mod, code, cf=True).regs[0], 2)
                # cmc inverts a set carry so jb is not taken.
                code = bytes([0xF5, 0x72, 0x06, 0xB8, 1, 0, 0, 0, 0xC3,
                              0xB8, 2, 0, 0, 0, 0xC3])
                self.assertEqual(self.run_code(mod, code, cf=True).regs[0], 1)

    def test_prefixed_forms(self):
        for name in TOOLS:
            with self.subTest(tool=name):
                mod = load(name)
                # REX.W and 66 prefixes are ignored for these opcodes.
                self.assertTrue(self.run_code(mod, bytes([0x48, 0xF9, 0xC3])).cf)
                self.assertFalse(
                    self.run_code(mod, bytes([0x66, 0xF8, 0xC3]), cf=True).cf)


if __name__ == "__main__":
    unittest.main()
