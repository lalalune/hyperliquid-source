"""Tests for the strict-hex-format consolidation in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

Built-in hex() formats a negative int as '-0x...' and a bool as
'0x1' instead of raising, so a computed address/offset/size that
underflows on malformed input silently yields plausible wrong
evidence. The tool now routes every computed-value hex() through
_hex_strict. The helper is loaded by AST extraction so the test
does not execute the tool's module-level verifier setup.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_hex_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), namespace)
            return namespace["_hex_strict"]
    raise AssertionError("_hex_strict helper not found in " + str(TOOL))


class HexStrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hex = staticmethod(load_helper())

    def test_positive_controls_unchanged(self):
        self.assertEqual(self.hex(0), "0x0")
        self.assertEqual(self.hex(255), "0xff")
        self.assertEqual(self.hex(0x3273856), "0x3273856")
        self.assertEqual(self.hex(2 ** 64 - 1), "0xffffffffffffffff")

    def test_index_types_unchanged(self):
        class Addr:
            def __index__(self):
                return 0x1234
        self.assertEqual(self.hex(Addr()), "0x1234")

    def test_negative_refused_instead_of_signed_hex(self):
        # hex(-16) would silently return '-0x10'.
        with self.assertRaises(ValueError):
            self.hex(-16)
        with self.assertRaises(ValueError):
            self.hex(-1)

    def test_bool_refused(self):
        with self.assertRaises(TypeError):
            self.hex(True)
        with self.assertRaises(TypeError):
            self.hex(False)

    def test_non_int_refused(self):
        with self.assertRaises(TypeError):
            self.hex(1.5)
        with self.assertRaises(TypeError):
            self.hex("0xff")
        with self.assertRaises(TypeError):
            self.hex(None)

    def test_all_eligible_sites_wrapped(self):
        source = TOOL.read_text(encoding="utf-8")
        self.assertEqual(source.count("_hex_strict("), 11)


if __name__ == "__main__":
    unittest.main()
