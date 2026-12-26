"""Exact JSON packet tests for action-wire-variant-dispatch-crosswalk-115.

The packet writer used to serialise its JSON evidence with bare
json.dumps: a non-finite float was written as the invalid JSON token
NaN/Infinity, non-string dict keys were silently coerced to strings
(1 and True collide, one entry overwriting the other), and
lone-surrogate strings passed through as invalid escapes -- all
written into the packet as if the analysis had produced them.  These
tests pin the hardened behaviour: exact JSON values render
byte-for-byte as json.dumps rendered them, anything else is refused
with ValueError before packet text is produced, and every packet
JSON site in the tool goes through the guard.
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_variant_dispatch_crosswalk_115 as tool  # noqa: E402


class ExactJsonPacketTests(unittest.TestCase):
    def test_exact_packet_renders_as_before(self):
        payload = {"binary_sha256": "ab12", "cases": 7, "ok": True,
                   "missing": None, "ratio": 1.5,
                   "rows": [{"name": "a", "count": 2}, ["x", -3]],
                   "nested": {"deep": [1, 2.5, "y"]}}
        for kwargs in ({}, {"indent": 1, "sort_keys": True},
                       {"indent": 2, "sort_keys": True}):
            self.assertEqual(tool._exact_json_text(payload, **kwargs),
                             json.dumps(payload, **kwargs))

    def test_fabricated_json_refused(self):
        bad = [
            ("nan", {"cases": float("nan")}),
            ("infinity", {"cases": float("inf")}),
            ("neg-infinity", {"cases": float("-inf")}),
            ("nested-nan", {"rows": [1, {"ratio": float("nan")}]}),
            ("int-key", {1: "a"}),
            ("bool-int-key-collision", {1: "a", True: "b"}),
            ("none-key", {None: "a"}),
            ("tuple-key", {(1, 2): "a"}),
            ("surrogate-value", {"name": "\ud800"}),
            ("surrogate-key", {"\ud800": 1}),
            ("bytes-value", {"digest": b"ab12"}),
            ("set-value", {"names": {"a", "b"}}),
            ("object-value", {"handle": object()}),
        ]
        for label, payload in bad:
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    tool._exact_json_text(payload, indent=1,
                                          sort_keys=True)

    def test_every_packet_json_site_is_guarded(self):
        src = Path(tool.__file__).read_text(encoding="utf-8")
        self.assertNotIn("write_text(json.dumps", src)
        self.assertGreaterEqual(src.count("_exact_json_text("),
                                1 + 1)  # call sites + definition


if __name__ == "__main__":
    unittest.main()
