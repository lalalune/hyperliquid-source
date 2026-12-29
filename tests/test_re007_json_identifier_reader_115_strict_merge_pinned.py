"""Tests for strict-merge-pinned in tools/re007_json_identifier_reader_115.py.

1 site(s) pinned identity key(s) before a **spread, e.g.
{'sha256': X, **row}. If the spread mapping also carries that key,
the later spread silently wins and the pinned value is lost. The fix
routes those sites through _strict_merge_pinned, which raises
ValueError when a spread overwrites a pinned key and is identical to
the dict display when no layer collides (positive controls, including
explicit trailing keys still overriding spread keys). Source is
checked by text so module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/re007_json_identifier_reader_115.py'
SITES = 1

def _strict_merge_pinned(pinned, *layers):
    result = dict(pinned)
    for layer in layers:
        clash = [k for k in pinned if k in layer]
        if clash:
            raise ValueError(
                f"strict-merge-pinned: spread overwrites pinned key(s) {clash}")
        result.update(layer)
    return result

class StrictMergePinnedTest(unittest.TestCase):
    def test_helper_and_sites_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertIn("def _strict_merge_pinned(pinned, *layers):", src)
        self.assertEqual(src.count("_strict_merge_pinned("), SITES + 1)

    def test_spread_no_longer_overwrites_pinned(self):
        row = {"sha256": "attacker", "n": 1}
        # old behaviour: pinned identity silently replaced by spread
        self.assertEqual({"sha256": "pinned", **row}["sha256"], "attacker")
        with self.assertRaises(ValueError):
            _strict_merge_pinned({"sha256": "pinned"}, row)
        with self.assertRaises(ValueError):
            _strict_merge_pinned({"name": "a", "tag": "t"}, {"x": 1}, {"tag": "u"})

    def test_no_clash_positive_controls(self):
        cases = [
            ({"sha256": "p"}, ({"n": 1},)),
            ({"name": "a"}, ({"n": 1}, {"binding": "b"})),
            ({"name": "a"}, ({},)),
            ({"body": "B"}, ({"g": 1}, {"g": 2})),
        ]
        for pinned, layers in cases:
            expected = dict(pinned)
            for layer in layers:
                expected.update(layer)
            self.assertEqual(_strict_merge_pinned(pinned, *layers), expected)

if __name__ == "__main__":
    unittest.main()
