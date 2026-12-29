"""Strict environ-empty regression tests for tools/node115_lu_bintableinit_caller_walk_60rsp_2sites.py.

The tool module is not imported (it needs the node #115 binary and sibling
tools); the helper is extracted by AST and exercised directly against a
patched environment, and the rewritten call sites are checked in the
source text.
"""
import ast
import os
import unittest
from pathlib import Path
from unittest import mock

TOOL = Path(__file__).resolve().parents[1] / "tools/node115_lu_bintableinit_caller_walk_60rsp_2sites.py"


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_env_or_default":
            namespace = {"os": os}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), namespace)
            return namespace["_env_or_default"]
    raise AssertionError("helper not found in %s" % TOOL)


class StrictEnvironEmptyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fn = staticmethod(load_helper())
        cls.source = TOOL.read_text(encoding="utf-8")

    def test_helper_defined_once_and_sites_rewritten(self):
        self.assertEqual(self.source.count("def _env_or_default("), 1)
        self.assertEqual(self.source.count("_env_or_default("), 2)
        # Only the helper itself still reads os.environ.get directly.
        self.assertEqual(self.source.count("os.environ.get("), 1)

    def test_unset_returns_default(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(self.fn("HL_TEST_OVERRIDE", "fallback"), "fallback")
            self.assertIsNone(self.fn("HL_TEST_OVERRIDE"))

    def test_empty_override_returns_default(self):
        with mock.patch.dict(os.environ, {"HL_TEST_OVERRIDE": ""}, clear=True):
            self.assertEqual(self.fn("HL_TEST_OVERRIDE", "fallback"), "fallback")
            self.assertIsNone(self.fn("HL_TEST_OVERRIDE"))

    def test_whitespace_override_returns_default(self):
        with mock.patch.dict(os.environ, {"HL_TEST_OVERRIDE": "  \t "}, clear=True):
            self.assertEqual(self.fn("HL_TEST_OVERRIDE", "fallback"), "fallback")

    def test_set_override_is_used(self):
        with mock.patch.dict(os.environ, {"HL_TEST_OVERRIDE": "/opt/objdump"}, clear=True):
            self.assertEqual(self.fn("HL_TEST_OVERRIDE", "fallback"), "/opt/objdump")
        with mock.patch.dict(os.environ, {"HL_TEST_OVERRIDE": "  /opt/objdump  "}, clear=True):
            self.assertEqual(self.fn("HL_TEST_OVERRIDE", "fallback"), "/opt/objdump")

    def test_old_environ_get_returned_empty(self):
        # Counterexample: the pre-fix shape returned "" for a set-but-empty
        # override, silently replacing the default with an empty value.
        with mock.patch.dict(os.environ, {"HL_TEST_OVERRIDE": ""}, clear=True):
            self.assertEqual(os.environ.get("HL_TEST_OVERRIDE", "fallback"), "")


if __name__ == "__main__":
    unittest.main()
