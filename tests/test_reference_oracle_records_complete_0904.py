"""Regression test (RE-007-node115-reference-oracle-boundaries)."""
import ast
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-007-node115-reference-oracle-boundaries/verify.py').read_text()
tree = ast.parse(SOURCE)
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) == 'records_mismatch'
              or any(getattr(t, 'id', '') in ('PIN_KEYS', 'CALL_KEYS')
                     for t in getattr(n, 'targets', [])))]
ns = {'re': re}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
records_mismatch = ns['records_mismatch']

class Exactness(unittest.TestCase):
    def test_deleted_call_now_rejected(self):
        pins = {k: "00" for k in ("0x451210", "0x450170", "0x458dc8",
                "0x458d50", "0x459010", "0x366fa53", "0x366fa60",
                "0x366fb4d")}
        calls = {k: {} for k in ("0x366f920", "0x366f966", "0x366fb47",
                 "0x366fbca", "0x366f93f", "0x366f9cf", "0x366fa0c",
                 "0x366fae6", "0x366fb10", "0x366fb18")}
        good = {"pins": pins, "calls": calls}
        self.assertIsNone(records_mismatch(good))
        # Deleting one of the ten calls used to pass unchecked.
        bad = {"pins": pins,
               "calls": {k: v for k, v in calls.items() if k != "0x366fb47"}}
        self.assertIsNotNone(records_mismatch(bad))


if __name__ == '__main__':
    unittest.main()
