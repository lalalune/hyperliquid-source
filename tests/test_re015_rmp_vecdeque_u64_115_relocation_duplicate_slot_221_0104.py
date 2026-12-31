"""re015-rmp-vecdeque-u64-115-relocation-duplicate-slot: duplicate relocation slot must be rejected."""
import ast
import hashlib
import inspect
import struct
import types
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/re015_rmp_vecdeque_u64_115.py'
_SECS = []
def _const(node):
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_const(e) for e in node.elts)
    if isinstance(node, ast.Dict):
        return all(_const(k) and _const(v) for k, v in zip(node.keys, node.values) if k)
    if isinstance(node, ast.UnaryOp):
        return _const(node.operand)
    if isinstance(node, ast.BinOp):
        return _const(node.left) and _const(node.right)
    return False
def _extract():
    src = TARGET.read_text(encoding='utf-8')
    tree = ast.parse(src)
    nodes = []
    for n in tree.body:
        if isinstance(n, ast.Assign) and _const(n.value) and all(isinstance(t, (ast.Name, ast.Tuple)) for t in n.targets):
            nodes.append(n)
        elif isinstance(n, ast.AnnAssign) and n.value is not None and _const(n.value):
            nodes.append(n)
        elif isinstance(n, ast.FunctionDef) and n.name in (
                'fail', 'need', 'require', '_require_fields', 'unique_sections', 'load'):
            nodes.append(n)
        elif isinstance(n, ast.ClassDef) and (n.name == 'Image' or n.name.endswith('Error')):
            nodes.append(n)
    def fail(msg):
        raise ValueError(msg)
    def need(cond, msg):
        if not cond:
            raise ValueError(msg)
    ns = {'__file__': str(TARGET), 'Path': Path, 'struct': struct,
           'hashlib': hashlib, 'fail': fail, 'need': need, 'require': need,
           'eh_frame_records': lambda data, secs=(): ([], []),
           'elf_index': types.SimpleNamespace(sections=lambda data: _SECS),
           'sections': lambda data: _SECS}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<fn>', 'exec'), ns)
    ns['fail'] = fail
    ns['need'] = need
    ns['require'] = need
    return ns
def _build(entries):
    data = b''.join(struct.pack('<QQq', slot, info, add) for slot, info, add in entries)
    _SECS[:] = [
        {'name': '.text', 'type': 1, 'address': 0x1000, 'offset': 0, 'size': 16, 'flags': 6},
        {'name': '.rela.dyn', 'type': 4, 'address': 0x2000, 'offset': 0, 'size': len(data), 'flags': 2},
        {'name': '.dynsym', 'type': 11, 'address': 0x3000, 'offset': 0, 'size': 96, 'flags': 2},
        {'name': '.dynstr', 'type': 3, 'address': 0x4000, 'offset': 0, 'size': 16, 'flags': 2},
        {'name': '.eh_frame', 'type': 1, 'address': 0x5000, 'offset': 0, 'size': 0, 'flags': 2},
        {'name': '.rodata', 'type': 1, 'address': 0x6000, 'offset': 0, 'size': 16, 'flags': 2},
    ]
    ns = _extract()
    digest = hashlib.sha256(data).hexdigest()
    ns['SHA256'] = digest
    ns['DIGEST'] = digest
    return ns, data

class DuplicateRelocationSlotTests(unittest.TestCase):
    def _call(self, entries):
        ns, data = _build(entries)
        cls = ns['Image']
        if 'check' in inspect.signature(cls.__init__).parameters:
            return cls(data, check=False)
        return cls(data)
    def test_single_slot_ok(self):
        self.assertEqual(self._call([(0x1000, 8, 0x2000)]).relative, {0x1000: 0x2000})
    def test_duplicate_slot_rejected(self):
        with self.assertRaises(ValueError):
            self._call([(0x1000, 8, 0x2000), (0x1000, 8, 0x3000)])
    def test_duplicate_across_types_rejected(self):
        with self.assertRaises(ValueError):
            self._call([(0x1000, 8, 0x2000), (0x1000, (6 << 32) | 6, 0)])
        with self.assertRaises(ValueError):
            self._call([(0x1000, (6 << 32) | 6, 0), (0x1000, 8, 0x2000)])

if __name__ == '__main__':
    unittest.main()
