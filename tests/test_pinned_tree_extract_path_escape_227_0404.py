"""pinned-tree-extract-path-escape: regression test (seri227)."""
import ast
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

TARGET = Path(__file__).resolve().parents[1] / "tests/pinned_tree.py"


def load(ns):
    tree = ast.parse(TARGET.read_text(encoding="utf-8"))
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(TARGET), "exec"), ns)
    return ns


def stub_subprocess(entries):
    listing = "".join(
        f"100644 blob {'a' * 40}\t{path}\0" for path, _ in entries).encode()
    blobs = b"".join(b"a" * 40 + b" blob " + str(len(data)).encode()
                     + b"\n" + data + b"\n" for _, data in entries)

    def run(args, **kwargs):
        return SimpleNamespace(stdout=listing if "ls-tree" in args else blobs)
    return SimpleNamespace(run=run)


class RegressionTests(unittest.TestCase):
    def extract(self, entries, prefixes, destination):
        ns = load({"os": os, "Path": Path, "ROOT": Path("."),
                   "ENV": {}, "subprocess": stub_subprocess(entries)})
        return ns["extract"]("abc123", prefixes, destination)

    def test_well_formed_prefix_tuple(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "out"
            count = self.extract([("research/a.txt", b"hi")], ("research/",), dest)
            self.assertEqual(count, 1)
            self.assertEqual((dest / "research/a.txt").read_bytes(), b"hi")

    def test_string_prefix_is_one_prefix_not_characters(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "out"
            # "evil.txt" starts with a character of "research/" but is not
            # under that prefix, so a bare string must not select it.
            count = self.extract([("evil.txt", b"x")], "research/", dest)
            self.assertEqual(count, 0)
            self.assertFalse((dest / "evil.txt").exists())

    def test_dotdot_path_cannot_escape_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "out"
            with self.assertRaises(ValueError):
                self.extract([("research/../evil.txt", b"x")],
                             ("research/",), dest)
            self.assertFalse((Path(tmp) / "evil.txt").exists())


if __name__ == "__main__":
    unittest.main()
