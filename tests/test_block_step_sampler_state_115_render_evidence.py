"""Render-evidence tests for block-step-sampler-state-115.

render() used to emit fabricated evidence as if bind() had produced
it: tuples, int keys, floats, bytes, subclass values and lone-surrogate text were silently rewritten by json.dumps or emitted as invalid JSON instead of being refused. These tests pin the hardened behaviour (as sibling
tools in this repo already enforce): exact UTF-8 evidence renders
byte-for-byte as before, anything else is refused with ValueError.
"""
import importlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULE = 'block_step_sampler_state_115'


class _Text(str):
    pass


class _Record(dict):
    pass


class RenderEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)

    def test_exact_evidence_renders_as_before(self):
        shared = {"n": -2}
        result = {"b": [1, True, None, "x"], "a": shared, "c": shared}
        self.assertEqual(
            self.mod.render(result),
            b'{\n  "a": {\n    "n": -2\n  },\n  "b": [\n    1,\n'
            b'    true,\n    null,\n    "x"\n  ],\n  "c": {\n'
            b'    "n": -2\n  }\n}\n')

    def test_empty_and_unicode_evidence_renders(self):
        self.assertEqual(self.mod.render({}), b"{}\n")
        self.assertEqual(self.mod.render({"a": "\u00e9"}),
                         b'{\n  "a": "\\u00e9"\n}\n')

    def test_surrogate_leaf_refused(self):
        with self.assertRaises(ValueError):
            self.mod.render({"a": "\ud800"})
        with self.assertRaises(ValueError):
            self.mod.render({"a": [{"b": "x\udfff"}]})

    def test_surrogate_key_refused(self):
        with self.assertRaises(ValueError):
            self.mod.render({"\ud800": 1})
        with self.assertRaises(ValueError):
            self.mod.render({"a": {"\udfff": 1}})

    def test_non_exact_evidence_refused(self):
        for bad in ({"a": (1, 2)}, {1: "x"}, {"a": float("nan")},
                    {"a": b"x"}, {"a": _Text("x")},
                    _Record(a=1), [{"a": 1}], "x", None):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError):
                    self.mod.render(bad)

    def test_cyclic_evidence_refused(self):
        result = {"a": []}
        result["a"].append(result)
        with self.assertRaises(ValueError):
            self.mod.render(result)


if __name__ == "__main__":
    unittest.main()
