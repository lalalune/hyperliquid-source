"""Tests for the strict-bin-format consolidation in tools/node_runtime_clap_arg_display_115.py.

Built-in bin() formats a negative int as '-0b...' and a bool as
'0b1' instead of raising, so a register value that underflows or
sign-extends below zero on malformed input silently yields a wrong
popcount/parity (bin(-5).count('1') counts magnitude bits). The
tool now routes every unmasked computed-value bin() through
_bin_strict. The helper is loaded by AST extraction so the test
does not execute the tool's module-level verifier setup.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node_runtime_clap_arg_display_115.py'


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_bin_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), namespace)
            return namespace["_bin_strict"]
    raise AssertionError("_bin_strict helper not found in " + str(TOOL))


class BinStrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin = staticmethod(load_helper())

    def test_positive_controls_unchanged(self):
        self.assertEqual(self.bin(0), "0b0")
        self.assertEqual(self.bin(255), "0b11111111")
        self.assertEqual(self.bin(5), "0b101")
        self.assertEqual(self.bin(5).count("1"), 2)
        self.assertEqual(self.bin(2 ** 64 - 1), "0b" + "1" * 64)

    def test_index_types_unchanged(self):
        class Addr:
            def __index__(self):
                return 0b1010
        self.assertEqual(self.bin(Addr()), "0b1010")

    def test_negative_refused_instead_of_signed_bin(self):
        # bin(-5) would silently return '-0b101' and count 2 bits.
        with self.assertRaises(ValueError):
            self.bin(-5)
        with self.assertRaises(ValueError):
            self.bin(-1)

    def test_bool_refused(self):
        with self.assertRaises(TypeError):
            self.bin(True)
        with self.assertRaises(TypeError):
            self.bin(False)

    def test_non_int_refused(self):
        with self.assertRaises(TypeError):
            self.bin(1.5)
        with self.assertRaises(TypeError):
            self.bin("0b101")
        with self.assertRaises(TypeError):
            self.bin(None)

    def test_all_eligible_sites_wrapped(self):
        source = TOOL.read_text(encoding="utf-8")
        self.assertEqual(source.count("_bin_strict("), 2)


if __name__ == "__main__":
    unittest.main()
