"""Signed LEB128 values that need ten bytes decode in every #115 unwind reader."""
import ast
import pathlib
import unittest

TOOLS = pathlib.Path(__file__).resolve().parents[1] / 'tools'
NEGATIVE = {
    -(1 << 63): bytes([0x80] * 9 + [0x7F]),
    -(1 << 62) - 1: bytes([0xFF] * 8 + [0xBF, 0x7F]),
}


def readers():
    """Each tool's own `_leb(data, offset, signed)` with the helpers it names, without importing the tool."""
    for path in sorted(TOOLS.glob('*.py')):
        text = path.read_text(encoding='utf-8')
        if 'def _leb(data, ' not in text:
            continue
        top = {}
        for node in ast.parse(text).body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                top[node.name] = node
            elif isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                top[node.targets[0].id] = node
        if len(top['_leb'].args.args) != 3:
            continue
        need, todo = {}, ['_leb']
        while todo:
            name = todo.pop()
            if name in top and name not in need:
                need[name] = top[name]
                todo += [n.id for n in ast.walk(top[name]) if isinstance(n, ast.Name)]
        body = sorted(need.values(), key=lambda node: node.lineno)
        scope = {}
        exec(compile(ast.Module(body, []), str(path), 'exec'), scope)
        yield path.name, scope['_leb']


class TenByteSignedLeb128(unittest.TestCase):
    def test_readers(self):
        found = list(readers())
        self.assertGreaterEqual(len(found), 130)
        for name, leb in found:
            with self.subTest(tool=name):
                for value, raw in NEGATIVE.items():
                    self.assertEqual(tuple(leb(raw, 0, True))[:2], (value, 10))
                self.assertEqual(tuple(leb(bytes([0xFF] * 9 + [0x00]), 0, True))[:2], ((1 << 63) - 1, 10))
                self.assertEqual(tuple(leb(bytes([0x7F]), 0, True))[:2], (-1, 1))
                # +2^63, -2^63 - 1 and a ten-byte spelling of -1 are refused.
                for raw in ([0x80] * 9 + [0x01], [0xFF] * 8 + [0x7F, 0x7E], [0xFF] * 9 + [0x7F]):
                    with self.assertRaises(ValueError):
                        leb(bytes(raw), 0, True)


if __name__ == '__main__':
    unittest.main()
