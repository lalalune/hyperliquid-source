"""Strict JSON-read tests for node115-lu-bintableinit-caller-walk-rsp-locksub-rsikey-4sites.

The packet/census JSON reader accepted fabricated records: duplicate
object keys (last one wins), NaN/Infinity/-Infinity constants, overflow
floats such as 1e999 (parsed as inf), lone-surrogate escapes and
UTF-16/32-encoded bytes.  These tests pin the hardened behaviour sibling
tools in this repo already enforce: well-formed JSON parses exactly as
before, anything else is refused with ValueError.
"""
import importlib
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULE = 'node115_lu_bintableinit_caller_walk_rsp_locksub_rsikey_4sites'


class JsonReadTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)

    def test_well_formed_json_parses_as_before(self):
        payload = {"binary_sha256": "ab12", "cases": 7, "ok": True,
                   "missing": None, "ratio": 1.5, "neg": -3,
                   "rows": [{"name": "a", "count": 2}, ["x", -3]],
                   "label": "caf\u00e9"}
        text = json.dumps(payload, indent=2, sort_keys=True)
        self.assertEqual(self.mod._exact_json_loads(text), payload)
        self.assertEqual(self.mod._exact_json_loads(text.encode("utf-8")),
                         payload)
        self.assertEqual(self.mod._exact_json_load(io.StringIO(text)),
                         payload)
        self.assertEqual(
            self.mod._exact_json_load(io.BytesIO(text.encode("utf-8"))),
            payload)
        self.assertEqual(self.mod._exact_json_loads('[1, 2.5, "x"]'),
                         [1, 2.5, "x"])

    def test_fabricated_json_refused(self):
        bad = ['{"a": 1, "a": 2}',
               '{"outer": {"a": 1, "a": 2}}',
               '{"cases": NaN}', '{"cases": Infinity}',
               '{"cases": -Infinity}', '{"ratio": 1e999}',
               '{"ratio": -1e999}', '{"name": "\\ud800"}',
               '{"\\ud800": 1}', '["\\udfff"]']
        for text in bad:
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    self.mod._exact_json_loads(text)
                with self.assertRaises(ValueError):
                    self.mod._exact_json_load(io.StringIO(text))

    def test_non_utf8_and_coerced_input_refused(self):
        for payload in ('{"a": 1}'.encode("utf-16"),
                        '{"a": 1}'.encode("utf-32"),
                        bytearray(b'{"a": 1}'), 123, None, True,
                        ["{}"], {"a": 1}):
            with self.subTest(payload=repr(payload)[:40]):
                with self.assertRaises(ValueError):
                    self.mod._exact_json_loads(payload)

    def test_every_json_read_site_is_guarded(self):
        src = Path(self.mod.__file__).read_text(encoding="utf-8")
        self.assertEqual(src.count("json.load("), 0)
        self.assertEqual(src.count("json.loads("), 2)
        self.assertGreaterEqual(
            src.count("_exact_json_loads(") + src.count("_exact_json_load("),
            2)
        self.assertGreaterEqual(
            src.count("parse_float=_exact_json_read_float"),
            2)


if __name__ == "__main__":
    unittest.main()
