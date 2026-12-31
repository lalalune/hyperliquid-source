"""Guard the strict-newline fix for tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py."""
import ast
import io
import tempfile
import unittest
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / "tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py"


class StrictNewlineTest(unittest.TestCase):
    def test_no_unpinned_text_stream_sites(self):
        tree = ast.parse(TARGET.read_text(encoding="utf-8"))
        unpinned = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if name == "open" and isinstance(func, ast.Attribute) and getattr(func.value, "id", None) == "os":
                continue
            keywords = {k.arg for k in node.keywords}
            if name == "open" and (isinstance(func, ast.Name) or isinstance(func, ast.Attribute)):
                mode = None
                if len(node.args) > 1:
                    mode = node.args[1]
                for kw in node.keywords:
                    if kw.arg == "mode":
                        mode = kw.value
                if mode is not None and not (isinstance(mode, ast.Constant) and isinstance(mode.value, str)):
                    continue
                if mode is not None and "b" in mode.value:
                    continue
                if "newline" not in keywords:
                    unpinned.append(node.lineno)
            elif name == "write_text" and isinstance(func, ast.Attribute):
                if "newline" not in keywords:
                    unpinned.append(node.lineno)
        self.assertEqual(unpinned, [])

    def test_default_read_translates_crlf_and_cr(self):
        wrapper = io.TextIOWrapper(io.BytesIO(b"a\r\nb\rc\n"), newline=None)
        self.assertEqual(wrapper.read(), "a\nb\nc\n")

    def test_pinned_read_preserves_file_bytes(self):
        wrapper = io.TextIOWrapper(io.BytesIO(b"a\r\nb\rc\n"), newline="\n")
        self.assertEqual(wrapper.read(), "a\r\nb\rc\n")

    def test_pinned_write_bytes_unchanged_on_this_platform(self):
        outputs = []
        for newline in (None, "\n"):
            buffer = io.BytesIO()
            wrapper = io.TextIOWrapper(buffer, newline=newline)
            wrapper.write("a\nb\n")
            wrapper.flush()
            outputs.append(buffer.getvalue())
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(outputs[1], b"a\nb\n")

    def test_pinned_write_text_exact_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "out.txt"
            target.write_text("a\nb\n", encoding="utf-8", newline="\n")
            self.assertEqual(target.read_bytes(), b"a\nb\n")


if __name__ == "__main__":
    unittest.main()
