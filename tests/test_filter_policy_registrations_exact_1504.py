"""Regression test (research/work-items/RE-001-filter-policy-registrations-115)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-filter-policy-registrations-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_LITERALS_TSV_EXACT', 'literals_tsv_exact_mismatch', 'EXPECTED_FN_612D2A0_OBJDUMP_TXT_EXACT', 'fn_612d2a0_objdump_txt_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert literals_tsv_exact_mismatch(EXPECTED_LITERALS_TSV_EXACT) is None
assert literals_tsv_exact_mismatch(EXPECTED_LITERALS_TSV_EXACT+['tampered'])=='literals.tsv'
assert literals_tsv_exact_mismatch([])=='literals.tsv'
assert fn_612d2a0_objdump_txt_exact_mismatch(EXPECTED_FN_612D2A0_OBJDUMP_TXT_EXACT) is None
assert fn_612d2a0_objdump_txt_exact_mismatch(EXPECTED_FN_612D2A0_OBJDUMP_TXT_EXACT+['tampered'])=='fn-612d2a0.objdump.txt'
assert fn_612d2a0_objdump_txt_exact_mismatch([])=='fn-612d2a0.objdump.txt'
print("exactness checks pass")
