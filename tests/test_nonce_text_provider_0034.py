"""Regression test (research/work-items/RE-001-node115-nonce-text-provider)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-nonce-text-provider/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_OFFLINE_EVIDENCE_MD_EXACT', 'offline_evidence_md_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert offline_evidence_md_exact_mismatch(EXPECTED_OFFLINE_EVIDENCE_MD_EXACT) is None
assert offline_evidence_md_exact_mismatch(EXPECTED_OFFLINE_EVIDENCE_MD_EXACT+['tampered'])=='OFFLINE_EVIDENCE.md'
assert offline_evidence_md_exact_mismatch([])=='OFFLINE_EVIDENCE.md'
print("exactness checks pass")
