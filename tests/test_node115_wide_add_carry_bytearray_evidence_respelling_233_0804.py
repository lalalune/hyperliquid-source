"""node115-wide-add-carry-bytearray-evidence-respelling: regression test (seri233)."""
from array import array
import ast, bisect, collections, copy, hashlib, json, os, re, struct, sys, tempfile, types, unittest
from collections import Counter, deque
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/node115_wide_add_carry.py'
FUNC = 'rel32_candidates'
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
class Sub(list):
    __repr__=lambda s:f'Sub({list(s)!r})'
class SubT(tuple):
    __repr__=lambda s:f'SubT({tuple(s)!r})'
class SubB(bytes):
    __repr__=lambda s:f'SubB({bytes(s)!r})'
class SubS(str):
    __repr__=lambda s:f'SubS({str(s)!r})'
class SubI(int):
    __repr__=lambda s:f'SubI({int(s)})'
class SubF(float):
    __repr__=lambda s:f'SubF({float(s)!r})'
class SubD(dict):
    __repr__=lambda s:f'SubD({dict(s)!r})'

class RegressionTests(unittest.TestCase):
    def test_well_formed(self):
        _extract()[FUNC](*[b'\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f !"#$%&\'()*+,-./0123456789:;<=>?', {'name': 'a', 'value': 2, 'offset': 2, 'size': 2, 'length': 2, 'count': 2, 'address': 2, 'va': 2, 'type': 2, 'kind': 2, 'id': 2, 'index': 2, 'start': 2, 'end': 2, 'addr': 2, 'slot': 2, 'reg': 2, 'flags': 2, 'width': 2, 'total': 2, 'amount': 2, 'price': 2, 'rows': [], 'items': [], 'data': b'ab', 'text': 'a', 'path': 'a/b', 'key': 'a', 'label': 'a', 'symbol': 'a', 'section': 'a', 'file': 'a', 'target': 'a', 'source': 'a', 'left': 2, 'right': 2, 'low': 2, 'high': 2, 'min': 2, 'max': 2, 'first': 2, 'last': 2, 'base': 2, 'limit': 2, 'capacity': 2, 'depth': 2, 'level': 2, 'version': 2, 'status': 2, 'code': 2, 'tag': 2, 'mode': 2, 'state': 2, 'result': [1, 2], 'output': [1, 2], 'input': 2, 'head': 2, 'tail': 2, 'next': 2, 'prev': 2, 'parent': 2, 'child': 2, 'entry': 2, 'exit': 2, 'begin': 2, 'finish': 2, 'time': 2, 'date': 2, 'year': 2, 'month': 2, 'day': 2, 'x': 1, 'a': 1, 'b': 2, 'flag': True, 'ok': True, 'condition': True}])
    def test_respelled_rejected(self):
        with self.assertRaises(Exception):
            _extract()[FUNC](*[bytearray(b'\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f !"#$%&\'()*+,-./0123456789:;<=>?'), {'name': 'a', 'value': 2, 'offset': 2, 'size': 2, 'length': 2, 'count': 2, 'address': 2, 'va': 2, 'type': 2, 'kind': 2, 'id': 2, 'index': 2, 'start': 2, 'end': 2, 'addr': 2, 'slot': 2, 'reg': 2, 'flags': 2, 'width': 2, 'total': 2, 'amount': 2, 'price': 2, 'rows': [], 'items': [], 'data': b'ab', 'text': 'a', 'path': 'a/b', 'key': 'a', 'label': 'a', 'symbol': 'a', 'section': 'a', 'file': 'a', 'target': 'a', 'source': 'a', 'left': 2, 'right': 2, 'low': 2, 'high': 2, 'min': 2, 'max': 2, 'first': 2, 'last': 2, 'base': 2, 'limit': 2, 'capacity': 2, 'depth': 2, 'level': 2, 'version': 2, 'status': 2, 'code': 2, 'tag': 2, 'mode': 2, 'state': 2, 'result': [1, 2], 'output': [1, 2], 'input': 2, 'head': 2, 'tail': 2, 'next': 2, 'prev': 2, 'parent': 2, 'child': 2, 'entry': 2, 'exit': 2, 'begin': 2, 'finish': 2, 'time': 2, 'date': 2, 'year': 2, 'month': 2, 'day': 2, 'x': 1, 'a': 1, 'b': 2, 'flag': True, 'ok': True, 'condition': True}])
if __name__ == '__main__':
    unittest.main()
