"""Tests for the strict-except consolidation in tools/node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site.py.

The tool scanned evidence (prior records / fingerprint inputs / a
git tree guard) inside ``try: ... except Exception: continue/pass``
handlers, so an unreadable or malformed record was silently skipped
and the check could pass on an incomplete corpus. Those handlers
now re-raise (fail closed); only a best-effort cache-write handler
may still swallow. The tool source is checked by AST so the test
does not execute the tool's module-level verifier setup; the
behaviour controls use the same handler shape.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site.py'


def swallow_sites(src):
    tree = ast.parse(src)
    trymap = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Try):
            for handler in node.handlers:
                trymap[handler.lineno] = node
    sites = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.type is not None and \
                isinstance(node.type, ast.Name) and node.type.id == "Exception" and \
                len(node.body) == 1 and isinstance(node.body[0], (ast.Continue, ast.Pass)):
            parent = trymap.get(node.lineno)
            tbody = " ".join((ast.get_source_segment(src, b) or "")
                             for b in parent.body) if parent else ""
            if "cache_path" in tbody and ("json.dump" in tbody or '"w"' in tbody):
                continue
            sites.append(node.lineno)
    return sites


class StrictExceptTest(unittest.TestCase):
    def test_no_evidence_scan_swallow_remains(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(swallow_sites(src), [])
        tree = ast.parse(src)
        reraised = [n for n in ast.walk(tree)
                    if isinstance(n, ast.ExceptHandler) and n.type is not None
                    and isinstance(n.type, ast.Name) and n.type.id == "Exception"
                    and len(n.body) == 1 and isinstance(n.body[0], ast.Raise)
                    and n.body[0].exc is None]
        self.assertGreaterEqual(len(reraised), 4)

    def scan(self, records):
        collected = []
        for record in records:
            try:
                collected.append(record["ranges"])
            except Exception:
                raise
        return collected

    def test_positive_controls_good_records_collected(self):
        self.assertEqual(self.scan([{"ranges": [1, 2]}, {"ranges": [3]}]),
                         [[1, 2], [3]])
        self.assertEqual(self.scan([]), [])

    def test_malformed_record_refused_not_skipped(self):
        # Under the old except-continue/pass shape this malformed
        # record was silently dropped and the scan passed on the
        # remaining corpus alone.
        with self.assertRaises(KeyError):
            self.scan([{"ranges": [1]}, {"bogus": True}])
        with self.assertRaises(TypeError):
            self.scan([None])


if __name__ == "__main__":
    unittest.main()
