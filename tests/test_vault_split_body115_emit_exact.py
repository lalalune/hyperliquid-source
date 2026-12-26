"""Emit exactness tests for vault-split-body115.

The tsv packet writer used to emit fabricated evidence as if the
reconstruction had produced it: tab/newline cells fabricating extra
TSV columns/rows, None/bool/float/bytes cells stringified, ragged
rows and duplicate/tab/empty headers written into the packet and packet JSON written with bare json.dumps (NaN/Infinity emitted as invalid JSON, non-string keys coerced/colliding, lone surrogates passed through).
These tests pin the hardened behaviour sibling tools in this repo
already enforce: a well-formed packet renders byte-for-byte as
before, anything else is refused with ValueError before it can
fabricate packet records.
"""
import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULE = 'vault_split_body115'
FN = 'tsv'

def call(mod, tmp, payload):
    from pathlib import Path
    args = []
    for a in payload:
        if a == "PATH":
            args.append(Path(tmp) / "o.tsv")
        elif a == "OUT":
            args.append(Path(tmp))
        else:
            args.append(a)
    fn = getattr(mod, FN)
    try:
        r = fn(*args)
    except TypeError:
        args = [str(a) if isinstance(a, Path) and a.name == "o.tsv"
                else a for a in args]
        r = fn(*args)
    if isinstance(r, (bytes, str, tuple, list)):
        return r
    files = {}
    for root, ds, fs in os.walk(tmp):
        for f in fs:
            files[f] = open(os.path.join(root, f), "rb").read()
    return files if files else r


class EmitExactTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)

    def test_exact_packet_renders_as_before(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(call(self.mod, tmp, ('cases.tsv', ['a', 'b'], [['1', '2'], [3, 'x']])), ('cases.tsv', 'a\tb\n1\t2\n3\tx\n'))

    def test_fabricated_emit_refused(self):
        bad = [('tab-cell', ('cases.tsv', ['a', 'b'], [['x\ty', '2']])), ('newline-cell', ('cases.tsv', ['a', 'b'], [['x\ny', '2']])), ('none-cell', ('cases.tsv', ['a', 'b'], [[None, '2']])), ('bool-cell', ('cases.tsv', ['a', 'b'], [[True, '2']])), ('float-cell', ('cases.tsv', ['a', 'b'], [[1.5, '2']])), ('bytes-cell', ('cases.tsv', ['a', 'b'], [[b'x', '2']])), ('ragged-row', ('cases.tsv', ['a', 'b'], [['only']])), ('surrogate-cell', ('cases.tsv', ['a', 'b'], [['\ud800', '2']])), ('duplicate-header', ('cases.tsv', ['a', 'a'], [['1', '2']])), ('tab-header', ('cases.tsv', ['a\tb', 'c'], [['1', '2']])), ('empty-header-cell', ('cases.tsv', ['', 'b'], [['1', '2']])), ('path-escape-name', ('../evil.tsv', ['a', 'b'], [['1', '2'], [3, 'x']])), ('tab-name', ('a\tb.tsv', ['a', 'b'], [['1', '2'], [3, 'x']]))]
        for label, payload in bad:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(ValueError):
                        call(self.mod, tmp, payload)

    def test_exact_json_packet_renders_as_before(self):
        import json
        payload = {"binary_sha256": "ab12", "cases": 7, "ok": True,
                   "missing": None, "ratio": 1.5,
                   "rows": [{"name": "a", "count": 2}, ["x", -3]]}
        for kwargs in ({}, {"indent": 1, "sort_keys": True},
                       {"indent": 2, "sort_keys": True}):
            self.assertEqual(
                self.mod._exact_emit_json_text(payload, **kwargs),
                json.dumps(payload, **kwargs))

    def test_fabricated_json_refused(self):
        bad = [{"cases": float("nan")}, {"cases": float("inf")},
               {1: "a"}, {1: "a", True: "b"}, {None: "a"},
               {"name": "\ud800"}, {"\ud800": 1},
               {"digest": b"ab12"}, {"names": {"a", "b"}}]
        for payload in bad:
            with self.assertRaises(ValueError):
                self.mod._exact_emit_json_text(payload, indent=1,
                                               sort_keys=True)

    def test_every_packet_json_site_is_guarded(self):
        src = Path(self.mod.__file__).read_text(encoding="utf-8")
        self.assertGreaterEqual(src.count("_exact_emit_json_text("),
                                1 + 1)


if __name__ == "__main__":
    unittest.main()
