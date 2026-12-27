"""Unicode strip/split tests for node-insert-helper-index-use-static.

Bare str.strip()/split() treat NBSP, em-space, NEL, U+2028 and
U+001C-1F as whitespace, so an ASCII evidence field padded or
separated by a Unicode space is silently normalised instead of
failing strict validation. The tool routes those sites through
_ascii_ws_strip()/_ascii_ws_split() (space/tab/CR/LF only).
Positive controls: ordinary ASCII text behaves exactly like
bare strip()/split(), including maxsplit and bytes input.
Self-comparison (`x != x.strip()`) and `not x.strip()`
validation sites are intentionally left bare: there, Unicode
padding must keep being rejected as non-empty/unequal.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node_insert_helper_index_use_static.py"


def load_helpers():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    ns = {}
    for node in tree.body:
        if (isinstance(node, ast.FunctionDef)
                and node.name in ("_ascii_ws_strip",
                                  "_ascii_ws_split")):
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         "<helper>", "exec"), ns)
    return ns["_ascii_ws_strip"], ns["_ascii_ws_split"]


def bare_sites(tree, source):
    parents = {}
    for n in ast.walk(tree):
        for c in ast.iter_child_nodes(n):
            parents[c] = n
    bad = []
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute)):
            continue
        attr = n.func.attr
        if attr in ("strip", "lstrip", "rstrip"):
            if n.args or n.keywords:
                continue
        elif attr == "split":
            if n.keywords and not (
                    len(n.keywords) == 1
                    and n.keywords[0].arg == "maxsplit"
                    and not n.args):
                continue
            if len(n.args) > 2:
                continue
            if n.args and not (isinstance(n.args[0], ast.Constant)
                               and n.args[0].value is None):
                continue
        else:
            continue
        recv = n.func.value
        if isinstance(recv, ast.Constant):
            continue
        par = parents.get(n)
        if attr in ("strip", "lstrip", "rstrip"):
            if isinstance(par, ast.UnaryOp) and \
                    isinstance(par.op, ast.Not):
                continue
            if isinstance(par, ast.Compare):
                others = [par.left] + list(par.comparators)
                recv_src = ast.get_source_segment(source, recv)
                if any(o is not n and
                       ast.get_source_segment(source, o) == recv_src
                       for o in others):
                    continue
        bad.append(n.lineno)
    return bad


class UnicodeStripSplitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _strip, _split = load_helpers()
        cls.strip = staticmethod(_strip)
        cls.split = staticmethod(_split)
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)

    def test_no_bare_sites_remain(self):
        self.assertEqual(bare_sites(self.tree, self.source), [])

    def test_unicode_space_preserved_by_strip(self):
        for ch in ("\u00a0", "\u2003", "\u0085", "\u2028",
                   "\x1c", "\x0b", "\x0c"):
            text = ch + "field" + ch
            self.assertEqual(self.strip(text), text, repr(ch))
            self.assertEqual(self.strip(text, "left"),
                             "field" + ch if False else text,
                             repr(ch))

    def test_ascii_strip_unchanged(self):
        for text in ("", "field", " \t field \r\n", "\n\n"):
            self.assertEqual(self.strip(text), text.strip(),
                             repr(text))
            self.assertEqual(self.strip(text, "left"),
                             text.lstrip(), repr(text))
            self.assertEqual(self.strip(text, "right"),
                             text.rstrip(), repr(text))

    def test_unicode_space_does_not_split(self):
        for ch in ("\u00a0", "\u2003", "\u0085", "\u2028",
                   "\x1c"):
            text = "mov" + ch + "%r13,%rdi"
            self.assertEqual(self.split(text), [text], repr(ch))
            self.assertEqual(len(text.split()), 2, repr(ch))

    def test_ascii_split_unchanged(self):
        for text in ("", "  ", "a", " a b ", "a\tb\r\nc",
                     "one  two   three"):
            self.assertEqual(self.split(text), text.split(),
                             repr(text))
            for ms in (0, 1, 2):
                self.assertEqual(self.split(text, ms),
                                 text.split(None, ms),
                                 (repr(text), ms))

    def test_bytes_input(self):
        self.assertEqual(self.strip(b" \t field \r\n"), b"field")
        self.assertEqual(self.strip(b"\x0bfield\x0c"),
                         b"\x0bfield\x0c")
        self.assertEqual(self.split(b"a\tb c"), [b"a", b"b", b"c"])


if __name__ == "__main__":
    unittest.main()
