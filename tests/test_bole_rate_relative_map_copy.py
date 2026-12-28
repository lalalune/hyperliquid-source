"""Tests for the relative-map copy in tools/bole_rate115.py.

Image.relative() caches the slot->addend map in self.relative_map. It
used to hand out the cached dict itself, so a caller that layered patched
slots into the returned map corrupted the cache for every later caller.
relative() now returns a copy on every call.

The helper is loaded by AST extraction so the test does not import the
whole tool module (which needs the node #115 ELF parsers).
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/bole_rate115.py"


def load_relative():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "Image":
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == "relative":
                    namespace = {}
                    exec(compile(ast.Module(body=[item], type_ignores=[]), str(TOOL), "exec"), namespace)
                    return namespace["relative"]
    raise AssertionError("Image.relative not found in " + str(TOOL))


class FakeImage:
    def __init__(self, mapping):
        self.relative_map = dict(mapping)
        self.relocations_calls = 0

    def relocations(self):
        self.relocations_calls += 1
        raise AssertionError("relocations() must not be re-run once cached")


class RelativeMapCopyTest(unittest.TestCase):
    def test_mutating_returned_map_leaves_cache_intact(self):
        relative = load_relative()
        img = FakeImage({0x1000: 0x2000})
        got = relative(img)
        self.assertEqual(got, {0x1000: 0x2000})
        got[0x1000] = 0x9999
        got[0x3000] = 1
        self.assertEqual(relative(img), {0x1000: 0x2000})
        self.assertEqual(img.relocations_calls, 0)

    def test_each_call_returns_a_fresh_copy(self):
        relative = load_relative()
        img = FakeImage({0x1000: 0x2000})
        self.assertIsNot(relative(img), relative(img))
        self.assertEqual(relative(img), {0x1000: 0x2000})

    def test_tool_returns_a_copy_not_the_cache(self):
        source = TOOL.read_text(encoding="utf-8")
        self.assertIn("return dict(self.relative_map)", source)


if __name__ == "__main__":
    unittest.main()
