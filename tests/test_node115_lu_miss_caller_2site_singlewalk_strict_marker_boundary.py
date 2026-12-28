"""Tests for strict-marker-boundary in tools/node115_lu_miss_caller_2site_singlewalk.py.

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
TOOL = ROOT / 'tools/node115_lu_miss_caller_2site_singlewalk.py'
NEEDLES = ['%fs:0x28', '%fs:0x330', '454c10', '634ebb0', '6352fc0', '63d2ae8', '63d2b90', '63d2ba8', '63d2bc2', '63d2c2c', '63d2c5a', '63d2c89', '63d2ca0', '63d2cb9', '63d2cdd', '63d2d02', '63d2d10', '63d2d28', '63d2d32', '63d2d5e', '63d2dad', '63d2dfe', '63d2e47', '63d2e67', '63d2e77', '63d2e89', '63d2eda', '63d2f3f', '63d2fac', '63d3020', '63d3040', '63d9700', '63ec4c0', '63edf10', '64da4b0', '65096c0', '6511a00', '67277c0', '6727a00', 'endbr64']
SITES = 58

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
