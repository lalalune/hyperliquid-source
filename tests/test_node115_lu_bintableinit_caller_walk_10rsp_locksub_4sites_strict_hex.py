"""Strict packet-hex tests for node115-lu-bintableinit-caller-walk-10rsp-locksub-4sites.

bytes.fromhex()/bytearray.fromhex() silently skip ASCII whitespace, so a
malformed packet hex field such as "48 89" decodes to the same bytes as
the canonical "4889" and passes evidence checks it should fail. These
tests pin the hardened behaviour: no variable-argument fromhex site
remains outside the strict_fromhex helper, well-formed hex (either case,
empty included) still decodes byte-identically (positive control), and
whitespace-embedded / odd-length / non-hex input is refused. The helper
is extracted via AST so the tool module (possible top-level side
effects) is never imported.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_lu_bintableinit_caller_walk_10rsp_locksub_4sites.py"


def load_helper(tree, source):
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "strict_fromhex":
            ns = {}
            exec(ast.get_source_segment(source, node), ns)
            return ns["strict_fromhex"]
    raise AssertionError("strict_fromhex helper not found")


def bare_sites(tree):
    bad = []

    def visit(node, in_helper):
        if isinstance(node, ast.FunctionDef) and node.name == "strict_fromhex":
            in_helper = True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)                 and node.func.attr == "fromhex"                 and isinstance(node.func.value, ast.Name)                 and node.func.value.id in ("bytes", "bytearray") and not in_helper:
            if not (node.args and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)):
                bad.append(node.lineno)
        for child in ast.iter_child_nodes(node):
            visit(child, in_helper)

    visit(tree, False)
    return bad


class StrictHexTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)
        cls.strict_fromhex = staticmethod(load_helper(cls.tree, cls.source))

    def test_no_bare_variable_fromhex_sites_remain(self):
        self.assertEqual(bare_sites(self.tree), [])

    def test_well_formed_hex_decodes_byte_identically(self):
        for text, want in [("", b""), ("4889", b"\x48\x89"),
                           ("4889BC24", b"\x48\x89\xbc\x24"),
                           ("00ff10", b"\x00\xff\x10")]:
            self.assertEqual(self.strict_fromhex(text), want)
            self.assertEqual(self.strict_fromhex(text), bytes.fromhex(text))
        out = self.strict_fromhex("4889", bytearray)
        self.assertIsInstance(out, bytearray)
        self.assertEqual(out, bytearray(b"\x48\x89"))

    def test_whitespace_embedded_hex_is_refused(self):
        for text in ["48 89", " 4889", "4889 ", "48\t89", "48\n89"]:
            self.assertEqual(bytes.fromhex(text), b"\x48\x89")
            with self.assertRaises(ValueError):
                self.strict_fromhex(text)
            with self.assertRaises(ValueError):
                self.strict_fromhex(text, bytearray)

    def test_malformed_hex_is_refused(self):
        for text in ["488", "48zz", "0x4889", "48-89", None, 4889, b"4889"]:
            with self.assertRaises(ValueError):
                self.strict_fromhex(text)


if __name__ == "__main__":
    unittest.main()
