"""Tests for strict-marker-boundary in tools/node115_lu_bintableinit_caller_2walk_fieldwrite_ecxgate_1site.py.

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
TOOL = ROOT / 'tools/node115_lu_bintableinit_caller_2walk_fieldwrite_ecxgate_1site.py'
NEEDLES = ['%fs:0x28', '63af027', '63af081', '63af0bc', '63af0c1', '63af0f0', '63af14d', '63af190', '63af1a8', '63af1e8', '63af23b', '63af2b9', '63af31d', '63af3c4', '65096c0', '67277c0', '6727a00']
SITES = 23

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
