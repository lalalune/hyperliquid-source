"""re009-indexed-artifact-content-115-nonalloc-section-mapping: non-allocated ELF section must not map a VA."""
import ast
import hashlib
import struct
import types
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/re009_indexed_artifact_content_115.py'
HELPER = 'section_of'
KIND = 'method_va'
DATA = bytes(range(16))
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
_HELPERS = ('fail', 'need', 'require', 'demand', '_require_fields', '_field',
            '_exact_data', '_exact_section_rows', '_respelled', '_bytes_like',
            '_bounded', '_u64', '_int', '_exact_int', 'require_exact_int',
            '_exact_bytes', '_section')
def _extract():
    src = TARGET.read_text(encoding='utf-8')
    tree = ast.parse(src)
    nodes = []
    for n in tree.body:
        if isinstance(n, ast.Assign) and _const(n.value) and all(isinstance(t, (ast.Name, ast.Tuple)) for t in n.targets):
            nodes.append(n)
        elif isinstance(n, ast.AnnAssign) and n.value is not None and _const(n.value):
            nodes.append(n)
        elif isinstance(n, ast.FunctionDef) and n.name in _HELPERS:
            nodes.append(n)
        elif isinstance(n, ast.ClassDef) and (n.name.endswith('Error') or n.name in ('Reject', 'EvidenceError')):
            nodes.append(n)
    target = None
    for n in ast.walk(tree):
        if isinstance(n, ast.FunctionDef) and n.name == HELPER:
            target = n
            break
    assert target is not None
    nodes.append(target)
    def fail(msg):
        raise ValueError(msg)
    def need(cond, msg='requirement failed'):
        if not cond:
            raise ValueError(msg)
    class _Err(ValueError):
        pass
    ns = {'__file__': str(TARGET), 'Path': Path, 'struct': struct,
           'hashlib': hashlib, 'fail': fail, 'need': need, 'require': need,
           'demand': need, '_require_fields': lambda *a: None,
           '_field': lambda obj, name: getattr(obj, name),
           'require_exact_int': lambda v, what='int': need(type(v) is int, what),
           'EvidenceError': _Err, 'Reject': _Err, 'DecodeError': _Err,
           'sections': lambda data: _SECS, 'data': DATA, 'secs': _SECS,
           'elf_index': types.SimpleNamespace(sections=lambda data: _SECS)}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<fn>', 'exec'), ns)
    ns['_require_fields'] = lambda *a: None
    ns['_field'] = lambda obj, name: getattr(obj, name)
    ns['require'] = need
    ns['need'] = need
    ns['demand'] = need
    ns['fail'] = fail
    return ns
def _call(flags):
    _SECS[:] = [{'name': '.text', 'type': 1, 'flags': flags,
                  'address': 0x1000, 'offset': 0, 'size': 16}]
    ns = _extract()
    fn = ns[HELPER]
    if KIND == 'factory':
        return fn(DATA)[1](0x1000, 8)
    if KIND in ('method', 'method_va'):
        fake = types.SimpleNamespace(sections=_SECS, secs=_SECS, mapped=_SECS,
                                     data=DATA, blob=DATA, file_backed=_SECS)
        return fn(fake, 0x1000, 8) if KIND == 'method' else fn(fake, 0x1000)
    if KIND == 'data_va':
        return fn(DATA, 0x1000)
    if KIND == 'data_va_size':
        return fn(DATA, 0x1000, 8)
    if KIND == 'data_secs_va_size':
        return fn(DATA, _SECS, 0x1000, 8)
    if KIND == 'secs_va_size':
        return fn(_SECS, 0x1000, 8)
    if KIND == 'secs_va_size_extra':
        try:
            return fn(_SECS, 0x1000, 8, len(DATA))
        except TypeError:
            return fn(_SECS, 0x1000, 8, False)
    if KIND == 'nested_named':
        return fn(0x1000, 8, '.text')
    return fn(0x1000, 8)
class NonallocSectionMappingTests(unittest.TestCase):
    def test_alloc_section_maps(self):
        self.assertIsNotNone(_call(0x6))
    def test_nonalloc_section_rejected(self):
        # SHF_EXECINSTR without SHF_ALLOC: present in the file, not
        # mapped in memory, so the VA must not resolve through it.
        try:
            result = _call(0x4)
        except Exception:
            return
        self.assertIsNone(result)
if __name__ == '__main__':
    unittest.main()
