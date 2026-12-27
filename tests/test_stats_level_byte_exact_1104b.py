"""Regression test (research/work-items/RE-001-stats-level-byte-115)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-stats-level-byte-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_LEVEL_WRITES_TSV_EXACT', 'level_writes_tsv_exact_mismatch', 'EXPECTED_STATS_MARKED_FDES_TSV_EXACT', 'stats_marked_fdes_tsv_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert level_writes_tsv_exact_mismatch(EXPECTED_LEVEL_WRITES_TSV_EXACT) is None
assert level_writes_tsv_exact_mismatch(EXPECTED_LEVEL_WRITES_TSV_EXACT+['tampered'])=='level-writes.tsv'
assert level_writes_tsv_exact_mismatch([])=='level-writes.tsv'
assert stats_marked_fdes_tsv_exact_mismatch(EXPECTED_STATS_MARKED_FDES_TSV_EXACT) is None
assert stats_marked_fdes_tsv_exact_mismatch(EXPECTED_STATS_MARKED_FDES_TSV_EXACT+['tampered'])=='stats-marked-fdes.tsv'
assert stats_marked_fdes_tsv_exact_mismatch([])=='stats-marked-fdes.tsv'
print("exactness checks pass")
