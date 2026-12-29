"""Regression test for the RE-001 multisig packet exactness helpers.

The packet checker must refuse a tampered README.md or MANIFEST.sha256.
This test extracts the exactness helpers from check.py by AST (the module
itself needs the node binary to import) and exercises them directly, plus
verifies the helpers are actually wired into main().
"""
import ast
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "research/work-items/RE-001-multisig-vec-bytes-2fb79c0/check.py").read_text()
tree = ast.parse(SOURCE)

WANT = [
    "EXPECTED_README_MD_EXACT",
    "readme_md_exact_mismatch",
    "EXPECTED_MANIFEST_SHA256_EXACT",
    "manifest_sha256_exact_mismatch",
]
nodes = [
    n
    for n in tree.body
    if isinstance(n, (ast.FunctionDef, ast.Assign))
    and (
        getattr(n, "name", None) in WANT
        or any(getattr(t, "id", "") in WANT for t in getattr(n, "targets", []))
    )
]
ns = {"hashlib": hashlib, "json": json, "re": __import__("re")}
exec(compile(ast.Module(body=nodes, type_ignores=[]), "check.py", "exec"), ns)
missing = [name for name in WANT if name not in ns]
if missing:
    raise AssertionError(f"check.py lacks exactness helper: {missing}")
globals().update(ns)

# The helpers must be wired into main(): a tampered packet must fail there.
main_src = ast.get_source_segment(SOURCE, next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main"))
assert "readme_md_exact_mismatch" in main_src, "main() does not check README.md"
assert "manifest_sha256_exact_mismatch" in main_src, "main() does not check MANIFEST.sha256"

# Exact committed content passes; any tamper is refused.
assert readme_md_exact_mismatch(EXPECTED_README_MD_EXACT) is None
assert readme_md_exact_mismatch(EXPECTED_README_MD_EXACT + ["tampered"]) == "README.md"
assert readme_md_exact_mismatch([]) == "README.md"
assert manifest_sha256_exact_mismatch(EXPECTED_MANIFEST_SHA256_EXACT) is None
assert manifest_sha256_exact_mismatch(EXPECTED_MANIFEST_SHA256_EXACT + ["tampered"]) == "MANIFEST.sha256"
assert manifest_sha256_exact_mismatch([]) == "MANIFEST.sha256"
# A tampered README hash line in the manifest is refused too.
tampered = list(EXPECTED_MANIFEST_SHA256_EXACT)
tampered[-2] = "0" * 64 + "  README.md"
assert manifest_sha256_exact_mismatch(tampered) == "MANIFEST.sha256"
print("exactness checks pass")
