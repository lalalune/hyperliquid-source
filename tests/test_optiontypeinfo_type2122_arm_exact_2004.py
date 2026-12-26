"""Regression test (research/work-items/RE-001-optiontypeinfo-type2122-arm-115)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-optiontypeinfo-type2122-arm-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_FN_60956F0_EMPTY_STATUS_OBJDUMP_TXT_EXACT', 'fn_60956f0_empty_status_objdump_txt_exact_mismatch', 'EXPECTED_FN_607D190_PARSE_MANAGER_OBJDUMP_TXT_EXACT', 'fn_607d190_parse_manager_objdump_txt_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert fn_60956f0_empty_status_objdump_txt_exact_mismatch(EXPECTED_FN_60956F0_EMPTY_STATUS_OBJDUMP_TXT_EXACT) is None
assert fn_60956f0_empty_status_objdump_txt_exact_mismatch(EXPECTED_FN_60956F0_EMPTY_STATUS_OBJDUMP_TXT_EXACT+['tampered'])=='fn-60956f0-empty-status.objdump.txt'
assert fn_60956f0_empty_status_objdump_txt_exact_mismatch([])=='fn-60956f0-empty-status.objdump.txt'
assert fn_607d190_parse_manager_objdump_txt_exact_mismatch(EXPECTED_FN_607D190_PARSE_MANAGER_OBJDUMP_TXT_EXACT) is None
assert fn_607d190_parse_manager_objdump_txt_exact_mismatch(EXPECTED_FN_607D190_PARSE_MANAGER_OBJDUMP_TXT_EXACT+['tampered'])=='fn-607d190-parse-manager.objdump.txt'
assert fn_607d190_parse_manager_objdump_txt_exact_mismatch([])=='fn-607d190-parse-manager.objdump.txt'
print("exactness checks pass")
