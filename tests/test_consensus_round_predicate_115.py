"""Round retention, typed iterator and unwind comparison."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-round-predicate"
spec = importlib.util.spec_from_file_location("round_predicate_115", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class RoundPredicate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.u.load_target()
        cls.doc = json.loads((HERE / 'records.json').read_text())
        cls.body = (HERE / 'object.bin').read_bytes()

    def test_comparison(self):
        v.verify(self.body, self.doc, self.target)
        self.assertEqual(self.doc['comparison']['raw_equal_bytes'], 630)

    def test_extent(self):
        for raw in (self.body[:-1], self.body + b'\x00'):
            with self.assertRaisesRegex(ValueError, 'predicate size'):
                v.verify(raw, self.doc, self.target)

    def test_changed_body(self):
        for i in [0, 66, 823, 1721, 2699]:
            altered = bytearray(self.body)
            altered[i] ^= 1
            with self.assertRaises(ValueError):
                v.verify(bytes(altered), self.doc, self.target)

    def test_missing_witness(self):
        altered = copy.deepcopy(self.doc)
        altered['compiler']['fields'].pop()
        with self.assertRaises(ValueError):
            v.verify(self.body, altered, self.target)

    def test_displaced_exception_target(self):
        altered = copy.deepcopy(self.doc)
        altered['compiler']['sites'][1][2] += 1
        with self.assertRaisesRegex(ValueError, 'landing'):
            v.verify(self.body, altered, self.target)

    def test_range_claim(self):
        altered = copy.deepcopy(self.doc)
        altered['compiler']['sites'][0][1] = 832
        with self.assertRaisesRegex(ValueError, 'protected ranges'):
            v.verify(self.body, altered, self.target)

    def test_call_roles(self):
        altered = copy.deepcopy(self.doc)
        altered['comparison']['calls'][4][0] = 'direct'
        with self.assertRaisesRegex(ValueError, 'comparison'):
            v.verify(self.body, altered, self.target)

    def test_manifest(self):
        entries = (HERE / 'MANIFEST.sha256').read_text().splitlines()
        expected = sorted(f'{v.digest(p.read_bytes())}  {p.name}' for p in HERE.iterdir()
                          if p.is_file() and p.name != 'MANIFEST.sha256')
        self.assertEqual(sorted(entries), expected)
