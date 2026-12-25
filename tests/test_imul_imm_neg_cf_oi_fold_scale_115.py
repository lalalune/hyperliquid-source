"""Regression test for negative-immediate imul CF/OF in oi_fold_scale_115 (#115)."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
for _name, _attrs in (("elf_index", {"sections": lambda blob: []}),
                      ("fde_extents", {"eh_frame_records": lambda blob, sections: (None, [])})):
    if _name not in sys.modules:
        _mod = types.ModuleType(_name)
        for _k, _v in _attrs.items():
            setattr(_mod, _k, _v)
        sys.modules[_name] = _mod


class TestOiFoldScaleImulNegImm(unittest.TestCase):
    def _run(self, code, regs):
        spec = importlib.util.spec_from_file_location(
            "oi_fold_scale_115", ROOT / "tools" / "oi_fold_scale_115.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        m = mod.Machine(None)
        for k, v in regs.items():
            m.regs[k] = v
        m.cf = m.of = True
        padded = code + b"\x90" * 16
        row = mod.decode(lambda va, n: padded[va - 0x1000:va - 0x1000 + n], 0x1000)
        m.step(row)
        return m

    def test_imul_r32_negative_imm32_no_overflow_clears_cf_of(self):
        # #115 .text @ 0x141b32e: 69 c0 4f c5 fd ff = imul eax, eax, -146097
        m = self._run(bytes.fromhex("69c04fc5fdff"), {0: 1})
        self.assertEqual(m.regs[0], 0xFFFDC54F)
        self.assertFalse(m.cf)
        self.assertFalse(m.of)

    def test_imul_r64_negative_imm8_overflow_and_fit(self):
        # #115 .text @ 0x143531a: 4d 6b f4 a8 = imul r14, r12, -88
        m_fit = self._run(bytes.fromhex("4d6bf4a8"), {12: 36})
        self.assertEqual(m_fit.regs[14], (-3168) & 0xFFFFFFFFFFFFFFFF)
        self.assertFalse(m_fit.cf)
        self.assertFalse(m_fit.of)

        m_ovf = self._run(bytes.fromhex("4d6bf4a8"), {12: 0x12154994024B2D59})
        self.assertTrue(m_ovf.cf)
        self.assertTrue(m_ovf.of)


if __name__ == "__main__":
    unittest.main()
