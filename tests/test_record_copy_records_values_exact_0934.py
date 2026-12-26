"""Regression test (RE-001-record-copy-4fce0-115)."""
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-record-copy-4fce0-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['DIGEST', 'records_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want
                     for t in getattr(n, 'targets', [])))]
ns = {}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
DIGEST = ns['DIGEST']
records_mismatch = ns['records_mismatch']

def good():
    return {"task": "RE-001", "target": "node #115", "target_sha256": DIGEST,
            "routine": {"address": "0x5d4fce0", "fde": "0x5d4fce0..0x5d4fd97"},
            "census": {"direct_calls": 112, "tail_jumps": 0,
                       "distinct_caller_fdes": 53,
                       "relative_relocations": 0, "stored_qwords": 0}}
class Exactness(unittest.TestCase):
    def test_values_bound(self):
        self.assertIsNone(records_mismatch(good()))
        bad = good(); bad["census"]["direct_calls"] = 111
        self.assertEqual(records_mismatch(bad), "records.json")
        bad = good(); bad["routine"]["address"] = "0x5d4f000"
        self.assertEqual(records_mismatch(bad), "records.json")

if __name__ == '__main__':
    unittest.main()
