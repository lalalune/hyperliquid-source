"""Tests for the tuple-except consolidation in tools/node115_prof_thread_leaves_bin.py.

The tool scanned prior-record evidence inside tuple handlers such
as ``except (ValueError, OSError): continue`` (plus a companion
single-ValueError range-parse ``pass`` in the same collector), so an
unreadable or malformed prior record / exhibit range was silently
skipped and the disjointness check could pass on an incomplete
corpus. Those handlers now re-raise (fail closed). The tool source is checked by AST so the test
does not execute the tool's module-level verifier setup; the
behaviour controls use the same handler shape.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_prof_thread_leaves_bin.py'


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
                (isinstance(node.type, ast.Tuple) or
                 (isinstance(node.type, ast.Name) and node.type.id == "ValueError")) and \
                len(node.body) == 1 and isinstance(node.body[0], (ast.Continue, ast.Pass)):
            parent = trymap.get(node.lineno)
            tbody = " ".join((ast.get_source_segment(src, b) or "")
                             for b in parent.body) if parent else ""
            if not ("json.load" in tbody or "parse_range" in tbody or
                    ('obj["start"]' in tbody and 'obj["end"]' in tbody)):
                continue
            sites.append(node.lineno)
    return sites


class TupleExceptTest(unittest.TestCase):
    def test_no_evidence_scan_swallow_remains(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(swallow_sites(src), [])
        tree = ast.parse(src)
        reraised = [n for n in ast.walk(tree)
                    if isinstance(n, ast.ExceptHandler) and n.type is not None
                    and (isinstance(n.type, ast.Tuple) or
                         (isinstance(n.type, ast.Name) and n.type.id == "ValueError"))
                    and len(n.body) == 1 and isinstance(n.body[0], ast.Raise)
                    and n.body[0].exc is None]
        self.assertGreaterEqual(len(reraised), 3)

    def scan(self, records):
        collected = []
        for record in records:
            try:
                collected.append(record["ranges"])
            except (ValueError, OSError, KeyError, TypeError):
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
