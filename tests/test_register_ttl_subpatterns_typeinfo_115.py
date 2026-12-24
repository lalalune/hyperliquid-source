"""Regression tests for PatternEntry.matches sub_patterns fallback and
REGISTER_TYPEINFO address in tools/register_ttl_objects_115.py.

Binary evidence:
- 0x61f8670..0x61f86da (PatternEntry::Matches): calls 0x61f8430 on the
  primary pattern (+0x08); on miss, walks the +0x30 sub_patterns vector
  (stride 0x20) calling 0x61f8430 on each alternate prefix.
- 0x6201000..0x6201034 (regmgr-6201000): op 0 stores the numeric
  typeinfo address 0x64d9380 at *to (lea 0x2d8351(%rip), %rax; mov %rax,(%rdi)).
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import register_ttl_objects_115 as m  # noqa: E402


class RegisterTtlSubpatternsAndTypeinfoTests(unittest.TestCase):
    def test_exact_match_falls_back_to_sub_patterns(self):
        pe = m.PatternEntry("TtlMergeOperator")
        pe.sub_patterns = ["LegacyTtlMerge", "AltTtlMerge"]
        self.assertTrue(pe.matches("TtlMergeOperator"))
        self.assertTrue(pe.matches("LegacyTtlMerge"))
        self.assertTrue(pe.matches("AltTtlMerge"))
        self.assertFalse(pe.matches("LegacyTtlMergeExtra"))
        self.assertFalse(pe.matches("Unknown"))

    def test_elements_match_falls_back_to_sub_patterns(self):
        pe = m.PatternEntry("TtlMerge")
        pe.sub_patterns = ["LegacyMerge", "AltMerge"]
        pe.elements = [(":", 3)]
        self.assertTrue(pe.matches("TtlMerge:42"))
        self.assertTrue(pe.matches("LegacyMerge:7"))
        self.assertTrue(pe.matches("AltMerge:-99"))
        self.assertFalse(pe.matches("LegacyMerge:abc"))
        self.assertFalse(pe.matches("LegacyMerge:"))

    def test_register_manager_typeinfo_address(self):
        self.assertEqual(m.REGISTER_TYPEINFO, 0x64D9380)
        captured = []
        orig_cls = m.StdFunction

        class CapturingStdFunction(orig_cls):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                captured.append(self)

        m.StdFunction = CapturingStdFunction
        try:
            m.register_ttl_objects()
        finally:
            m.StdFunction = orig_cls

        self.assertEqual(len(captured), 1)
        fn = captured[0]
        self.assertEqual(fn.typeinfo, 0x64D9380)
        out = [None]
        self.assertFalse(fn.manager_call(out, [None], 0))
        self.assertEqual(out[0], 0x64D9380)


if __name__ == "__main__":
    unittest.main()
