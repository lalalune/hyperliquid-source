"""Tests for strict-marker-boundary in tools/node115_lu_miss_caller_6site_twowalk.py.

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
TOOL = ROOT / 'tools/node115_lu_miss_caller_6site_twowalk.py'
NEEDLES = ['%fs:0x330', '634ebb0', '6352fc0', '63637f0', '63bd6c0', '63bf680', '63c66d0', '63c9500', '63cba10', '63ccda1', '63ccdb5', '63cce24', '63ccf55', '63ccfb4', '63cd000', '63cd01d', '63cd022', '63cd048', '63cd060', '63cd06b', '63cd135', '63cd140', '63cd158', '63cd1b0', '63cd200', '63cd218', '63cd230', '63cd260', '63cd290', '63cd2dd', '63cd32c', '63cd378', '63cd3c4', '63cd424', '63cd486', '63cd4e8', '63cd501', '63cd567', '63cd5cb', '63cd5d0', '63cd62f', '63cd67c', '63cd6ee', '63cd794', '63cd7c6', '63cd806', '63cd83f', '63cd878', '63cd8da', '63d39a0', '63d3aa0', '63d9700', '63edf10', '63f0b70', '63f0d70', '63f17b0', '64da4b0', '65096c0', '6511a00', '67277c0', '6727a00', 'endbr64']
SITES = 74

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
