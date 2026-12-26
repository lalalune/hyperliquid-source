"""Regression test (research/work-items/RE-001-node115-vault-diagnostic)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-vault-diagnostic/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_REPLAY_JSON_EXACT', 'replay_json_exact_mismatch', 'EXPECTED_SCOPED_TESTS_TXT_EXACT', 'scoped_tests_txt_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert replay_json_exact_mismatch(copy.deepcopy(EXPECTED_REPLAY_JSON_EXACT)) is None
_bad=copy.deepcopy(EXPECTED_REPLAY_JSON_EXACT)
_bad = dict(_bad, __tamper__=1) if isinstance(_bad,dict) else (_bad+['__tamper__'] if isinstance(_bad,list) else '__tamper__')
assert replay_json_exact_mismatch(_bad)=='replay.json'
assert scoped_tests_txt_exact_mismatch(EXPECTED_SCOPED_TESTS_TXT_EXACT) is None
assert scoped_tests_txt_exact_mismatch(EXPECTED_SCOPED_TESTS_TXT_EXACT+['tampered'])=='scoped-tests.txt'
assert scoped_tests_txt_exact_mismatch([])=='scoped-tests.txt'
print("exactness checks pass")
