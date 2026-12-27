"""Ascii-splitlines tests for node-insert-helper-index-use-static.

str.splitlines() also splits on form feed, vertical tab,
\x1c-\x1e, NEL and U+2028/U+2029, so evidence/source text
containing those bytes silently gains extra lines and line
numbers/counts shift versus the original. The tool routes
evidence splitting through _split_ascii_lines(), which splits
only on \n (\r\n/\r normalised). Positive controls: ordinary
\n/\r\n/\r text, trailing newlines, empty input and
keepends behave exactly like splitlines().
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node_insert_helper_index_use_static.py"


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if (isinstance(node, ast.FunctionDef)
                and node.name == "_split_ascii_lines"):
            ns = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         "<helper>", "exec"), ns)
            return ns["_split_ascii_lines"]
    raise AssertionError("helper missing")


def unguarded_splitlines(tree):
    bad = []
    for n in ast.walk(tree):
        if (isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute)
                and n.func.attr == "splitlines"):
            recv = n.func.value
            if isinstance(recv, ast.Name) and recv.id == "__doc__":
                continue
            if isinstance(recv, ast.Constant):
                continue
            bad.append(n.lineno)
    return bad


class AsciiSplitlinesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.split = staticmethod(load_helper())
        cls.tree = ast.parse(TOOL.read_text(encoding="utf-8"))

    def test_no_unguarded_splitlines_remain(self):
        self.assertEqual(unguarded_splitlines(self.tree), [])

    def test_ordinary_text_matches_splitlines(self):
        for text in ("", "a", "a\n", "a\nb\n", "a\r\nb\r\n",
                     "a\rb", "\n", "a\n\n", "one\ntwo\nthree"):
            self.assertEqual(self.split(text), text.splitlines(),
                             repr(text))
            self.assertEqual(self.split(text, keepends=True),
                             text.splitlines(keepends=True),
                             repr(text))

    def test_exotic_boundaries_do_not_split(self):
        for ch in ("\x0c", "\x0b", "\x1c", "\x1d", "\x1e",
                   "\x85", "\u2028", "\u2029"):
            text = "alpha" + ch + "beta\ngamma\n"
            self.assertEqual(self.split(text),
                             ["alpha" + ch + "beta", "gamma"],
                             repr(ch))

    def test_bytes_input(self):
        self.assertEqual(self.split(b"a\x0cb\r\nc\n"),
                         [b"a\x0cb", b"c"])
        self.assertEqual(self.split(b""), [])


if __name__ == "__main__":
    unittest.main()
