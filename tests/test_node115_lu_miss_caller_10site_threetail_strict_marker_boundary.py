"""Tests for strict-marker-boundary in tools/node115_lu_miss_caller_10site_threetail.py.

Disassembly markers (call targets, comment addresses, %fs
displacements, immediates, endbr64, bare target addresses) were
matched by plain substring (``in`` / ``str.count``), so a longer
hex token containing the marker as a prefix counted as the exact
marker: ``call   61cf6700`` satisfied ``"call   61cf670" in dis``,
``cmp    $0x80`` satisfied ``"cmp    $0x8"``, ``%fs:0x280``
satisfied ``"%fs:0x28"``, ``# 4376fd0`` satisfied ``"# 4376fd"``,
and a symbol such as ``<my_endbr64_helper>`` satisfied
``"endbr64"``. Every site now uses a token-boundary regex
``(?<![A-Za-z0-9_])MARKER(?![0-9a-fA-F])``. Exact markers behave
identically old vs new (positive controls). Source is checked by
text so module-level setup is not run.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lu_miss_caller_10site_threetail.py'
NEEDLES = ['%fs:0x330', '634ebb0', '6352fc0', '63637f0', '63bd6c0', '63d0080', '63d185e', '63d1878', '63d1893', '63d1902', '63d1930', '63d19cb', '63d1a0a', '63d1a3a', '63d1a87', '63d1ac8', '63d1b10', '63d1b3f', '63d1b8d', '63d1ba3', '63d1bb5', '63d1be0', '63d1c45', '63d1c62', '63d1c8e', '63d1cdf', '63d1d2c', '63d1d7c', '63d1daf', '63d1dcb', '63d1e1b', '63d1e6b', '63d1ebe', '63d1ee2', '63d2025', '63d2076', '63d20c5', '63d20f8', '63d2131', '63d2180', '63d241f', '63d2530', '63d255a', '63d26d2', '63d2713', '63d274c', '63d2854', '63d287b', '63d2996', '63d29c4', '63d2a4c', '63d2a51', '63d9700', '63ec4c0', '63edf10', '63f0d70', '64da4b0', '65096c0', '6511a00', '67277c0', '6727a00', 'endbr64']
SITES = 98

def old_in(needle, text):
    return needle in text

def new_in(needle, text):
    pat = r"(?<![A-Za-z0-9_])" + re.escape(needle) + r"(?![0-9a-fA-F])"
    return re.search(pat, text) is not None

def new_count(needle, text):
    pat = r"(?<![A-Za-z0-9_])" + re.escape(needle) + r"(?![0-9a-fA-F])"
    return len(re.findall(pat, text))

class StrictMarkerBoundaryTest(unittest.TestCase):
    def test_boundary_sites_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("(?<![A-Za-z0-9_])"), SITES)
        self.assertEqual(src.count("(?![0-9a-fA-F])"), SITES)

    def test_exact_markers_positive_controls(self):
        for needle in NEEDLES:
            text = "\t" + needle + " <foo>\n"
            self.assertTrue(old_in(needle, text), needle)
            self.assertTrue(new_in(needle, text), needle)
            self.assertEqual(text.count(needle), new_count(needle, text), needle)

    def test_longer_hex_token_no_longer_matches(self):
        for needle in NEEDLES:
            text = "\t" + needle + "0 <foo>\n"
            # old substring match accepts the longer token
            self.assertTrue(old_in(needle, text), needle)
            self.assertFalse(new_in(needle, text), needle)
            self.assertEqual(new_count(needle, text), 0, needle)

    def test_embedded_marker_no_longer_matches(self):
        for needle in NEEDLES:
            text = "\tx" + needle + " <foo>\n"
            self.assertTrue(old_in(needle, text), needle)
            self.assertFalse(new_in(needle, text), needle)

if __name__ == "__main__":
    unittest.main()
