"""Unicode-strip tests for packet-x5-stored-pointer-readers.

Bare str.strip() strips all Unicode whitespace (NBSP,
em-space, NEL, VT/FF), silently altering a packet text field
padded with a Unicode space. These tests pin the hardened
behaviour: no bare strip/lstrip/rstrip site remains,
Unicode-space padding is preserved by the ASCII set, and
ASCII whitespace trimming is unchanged (positive control).
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "packet_x5_stored_pointer_readers.py"
ASCII_WS = " \t\r\n"


def bare_strip_sites(tree):
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if not (isinstance(f, ast.Attribute)
                and f.attr in ("strip", "lstrip", "rstrip")):
            continue
        if not node.args and not node.keywords:
            bad.append((node.lineno, f.attr))
    return bad


class UnicodeStripTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(TOOL.read_text(encoding="utf-8"))

    def test_no_bare_strip_sites_remain(self):
        self.assertEqual(bare_strip_sites(self.tree), [])

    def test_unicode_space_preserved(self):
        text = chr(0xa0) + "field" + chr(0x2003)
        self.assertEqual(text.strip(ASCII_WS), text)
        self.assertEqual(text.strip(), "field")

    def test_ascii_whitespace_unchanged(self):
        text = " \t field \r\n"
        self.assertEqual(text.strip(ASCII_WS), "field")
        self.assertEqual(text.strip(ASCII_WS), text.strip())


if __name__ == "__main__":
    unittest.main()
