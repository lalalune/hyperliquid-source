import ast
import json
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/writable_file_writer_writebufferedwithchecksum115.py'
HELPERS = ("_strict_read_and_close", "_strict_load_and_close",
           "_strict_dump_and_close")


def load_helpers():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    nodes = [n for n in tree.body
             if isinstance(n, ast.FunctionDef) and n.name in HELPERS]
    assert nodes, "helper missing"
    ns = {}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "<helper>", "exec"), ns)
    return ns


NS = load_helpers()


def is_open_call(node):
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    return (isinstance(func, ast.Name) and func.id == "open") or \
        (isinstance(func, ast.Attribute) and func.attr == "open")


class FakeHandle:
    def __init__(self, fail=False):
        self.closed = False
        self.fail = fail

    def read(self, *args):
        if self.fail:
            raise ValueError("boom")
        return b"payload"

    def close(self):
        self.closed = True


class StrictOpenCloseTest(unittest.TestCase):
    def test_no_bare_site_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        bare = strict_calls = 0
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in ("read", "readline", "readlines") \
                        and is_open_call(node.func.value):
                    bare += 1
                if node.func.attr == "load" and node.args \
                        and is_open_call(node.args[0]):
                    bare += 1
                if node.func.attr == "dump" and len(node.args) >= 2 \
                        and is_open_call(node.args[1]):
                    bare += 1
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                    and node.func.id in HELPERS:
                strict_calls += 1
        self.assertEqual(bare, 0)
        self.assertGreaterEqual(strict_calls, 6)

    def test_handle_closed_on_success_and_failure(self):
        # Defect shown: open(path).read() / json.load(open(path))
        # leaves closing to refcounting/GC; a failing read/parse
        # keeps the handle alive in the retained traceback.
        if "_strict_read_and_close" in NS:
            ok = FakeHandle()
            self.assertEqual(
                NS["_strict_read_and_close"](ok, "read"), b"payload")
            self.assertTrue(ok.closed)
            bad = FakeHandle(fail=True)
            with self.assertRaises(ValueError):
                NS["_strict_read_and_close"](bad, "read")
            self.assertTrue(bad.closed)
        if "_strict_load_and_close" in NS:
            ok = FakeHandle()
            self.assertEqual(
                NS["_strict_load_and_close"](lambda h: {"a": 1}, ok),
                {"a": 1})
            self.assertTrue(ok.closed)

            def boom(handle):
                raise ValueError("bad json")

            bad = FakeHandle()
            with self.assertRaises(ValueError):
                NS["_strict_load_and_close"](boom, bad)
            self.assertTrue(bad.closed)
        if "_strict_dump_and_close" in NS:
            ok = FakeHandle()
            NS["_strict_dump_and_close"](lambda d, h: None, {"a": 1}, ok)
            self.assertTrue(ok.closed)

    def test_real_files_unchanged_positive_control(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            blob = root / "blob.bin"
            blob.write_bytes(b"\x00\x01evidence")
            if "_strict_read_and_close" in NS:
                self.assertEqual(
                    NS["_strict_read_and_close"](open(blob, "rb"), "read"),
                    b"\x00\x01evidence")
            doc = root / "doc.json"
            doc.write_text(json.dumps({"k": [1, 2]}), encoding="utf-8")
            if "_strict_load_and_close" in NS:
                self.assertEqual(
                    NS["_strict_load_and_close"](
                        json.load, open(doc, encoding="utf-8")),
                    {"k": [1, 2]})
            if "_strict_dump_and_close" in NS:
                out = root / "out.json"
                NS["_strict_dump_and_close"](
                    json.dump, {"k": 3}, open(out, "w", encoding="utf-8"))
                self.assertEqual(
                    json.loads(out.read_text(encoding="utf-8")), {"k": 3})


if __name__ == "__main__":
    unittest.main()
