"""node115-const-hex-avx2-dispatch-bool-field-int-respelling: regression test (seri232)."""
import ast, bisect, collections, copy, hashlib, json, os, re, struct, sys, tempfile, types, unittest
from collections import Counter, deque
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/node115_const_hex_avx2_dispatch.py'
FUNC = '_require'
def _extract(optimize=0):
    src = TARGET.read_text(encoding='utf-8'); tree = ast.parse(src)
    def fail(m): raise ValueError(m)
    def need(c, m='requirement failed'):
        if not c: raise ValueError(m)
    class _Err(ValueError): pass
    ns = {'__file__': str(TARGET), 'Path': Path, 'struct': struct, 'hashlib': hashlib,
          'json': json, 're': re, 'os': os, 'sys': sys, 'bisect': bisect,
          'collections': collections, 'Counter': Counter, 'deque': deque,
          'Decimal': Decimal, 'Fraction': Fraction, 'tempfile': tempfile,
          'fail': fail, 'need': need, 'require': need, 'demand': need,
          'EvidenceError': _Err, 'Reject': _Err, 'DecodeError': _Err,
          'PacketError': _Err, 'ToolError': _Err, 'ROOT': Path('.'), 'TARGET': Path('.')}
    for n in tree.body:
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            if isinstance(n, ast.ImportFrom) and n.module and n.module.split('.')[0] in ('elf_index', 'fde_extents'):
                continue
            try: exec(compile(ast.Module(body=[n], type_ignores=[]), '<i>', 'exec'), ns)
            except BaseException: pass
    def const(node):
        if isinstance(node, ast.Constant): return True
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)): return all(const(e) for e in node.elts)
        if isinstance(node, ast.Dict): return all(const(k) and const(v) for k, v in zip(node.keys, node.values) if k)
        if isinstance(node, ast.UnaryOp): return const(node.operand)
        if isinstance(node, ast.BinOp): return const(node.left) and const(node.right)
        if isinstance(node, ast.Name): return True
        return False
    for n in tree.body:
        if isinstance(n, ast.Assign) and ((const(n.value) and all(isinstance(t, (ast.Name, ast.Tuple)) for t in n.targets)) or (isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Attribute) and n.value.func.attr == 'compile')):
            try: exec(compile(ast.Module(body=[n], type_ignores=[]), '<c>', 'exec'), ns)
            except BaseException: pass
    defs = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    wanted = {FUNC}; frontier = [defs[FUNC]]
    while frontier:
        node = frontier.pop()
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in defs and sub.id not in wanted:
                wanted.add(sub.id); frontier.append(defs[sub.id])
    nodes = copy.deepcopy([defs[k] for k in wanted])
    for n in nodes:
        if hasattr(n, 'decorator_list'): n.decorator_list = []
        if isinstance(n, ast.ClassDef):
            for m in n.body:
                if hasattr(m, 'decorator_list'):
                    m.decorator_list = [d for d in m.decorator_list if isinstance(d, ast.Name) and d.id in ('property', 'staticmethod', 'classmethod')]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<fn>', 'exec', optimize=optimize), ns)
    return ns
class Sub(list): pass
class SubT(tuple): pass
class SubB(bytes): pass
class SubS(str): pass

class RegressionTests(unittest.TestCase):
    def test_well_formed(self):
        _extract()[FUNC](*[True, b'\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~\x7f\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x8b\x8c\x8d\x8e\x8f\x90\x91\x92\x93\x94\x95\x96\x97\x98\x99\x9a\x9b\x9c\x9d\x9e\x9f\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad\xae\xaf\xb0\xb1\xb2\xb3\xb4\xb5\xb6\xb7\xb8\xb9\xba\xbb\xbc\xbd\xbe\xbf\xc0\xc1\xc2\xc3\xc4\xc5\xc6\xc7\xc8\xc9\xca\xcb\xcc\xcd\xce\xcf\xd0\xd1\xd2\xd3\xd4\xd5\xd6\xd7\xd8\xd9\xda\xdb\xdc\xdd\xde\xdf\xe0\xe1\xe2\xe3\xe4\xe5\xe6\xe7\xe8\xe9\xea\xeb\xec\xed\xee\xef\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9\xfa\xfb\xfc\xfd\xfe\xff'])
    def test_respelled_rejected(self):
        with self.assertRaises(Exception):
            _extract()[FUNC](*[1, b'\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~\x7f\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x8b\x8c\x8d\x8e\x8f\x90\x91\x92\x93\x94\x95\x96\x97\x98\x99\x9a\x9b\x9c\x9d\x9e\x9f\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad\xae\xaf\xb0\xb1\xb2\xb3\xb4\xb5\xb6\xb7\xb8\xb9\xba\xbb\xbc\xbd\xbe\xbf\xc0\xc1\xc2\xc3\xc4\xc5\xc6\xc7\xc8\xc9\xca\xcb\xcc\xcd\xce\xcf\xd0\xd1\xd2\xd3\xd4\xd5\xd6\xd7\xd8\xd9\xda\xdb\xdc\xdd\xde\xdf\xe0\xe1\xe2\xe3\xe4\xe5\xe6\xe7\xe8\xe9\xea\xeb\xec\xed\xee\xef\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9\xfa\xfb\xfc\xfd\xfe\xff'])
if __name__ == '__main__':
    unittest.main()
