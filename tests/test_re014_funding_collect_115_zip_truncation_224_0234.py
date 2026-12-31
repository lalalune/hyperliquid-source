"""re014-funding-collect-115-zip-truncation: regression test (seri224)."""
import ast
import bisect
import collections
import hashlib
import json
import os
import re
import struct
import sys
import tempfile
import types
import unittest
from collections import Counter, deque
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / 'tools/re014_funding_collect_115.py'


class _Past(Exception):
    """Raised by stubs once execution passes the guarded site."""


def _sec(name, address, flags, size=16, offset=0, type=1):
    return {'name': name, 'type': type, 'flags': flags,
             'address': address, 'offset': offset, 'size': size}


def _fde(start, end, **kw):
    row = {'start': start, 'end': end, 'fde': start + 0x9000, 'cie': 0, 'lsda': None}
    row.update(kw)
    return row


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
    if isinstance(node, ast.Name):
        return True
    return False


def _extract(func, extra=()):
    src = TARGET.read_text(encoding='utf-8')
    tree = ast.parse(src)

    def fail(msg):
        raise ValueError(msg)

    def need(cond, msg='requirement failed'):
        if not cond:
            raise ValueError(msg)

    class _Err(ValueError):
        pass

    ns = {'__file__': str(TARGET), 'Path': Path, 'struct': struct, 'hashlib': hashlib,
           'json': json, 're': re, 'os': os, 'sys': sys, 'bisect': bisect,
           'collections': collections, 'Counter': Counter, 'deque': deque,
           'fail': fail, 'need': need, 'require': need, 'demand': need,
           '_require_fields': lambda *a: None,
           'EvidenceError': _Err, 'Reject': _Err, 'DecodeError': _Err,
           'PacketError': _Err, 'ToolError': _Err, 'ROOT': Path('.')}
    # Module-level constant assignments, in order; skip any that need
    # names the extraction does not provide.
    for n in tree.body:
        if isinstance(n, ast.Assign) and _const(n.value) and \
                all(isinstance(t, (ast.Name, ast.Tuple)) for t in n.targets):
            try:
                exec(compile(ast.Module(body=[n], type_ignores=[]), '<const>', 'exec'), ns)
            except Exception:
                pass
        elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and                 isinstance(n.value.func, ast.Attribute) and n.value.func.attr == 'compile':
            try:
                exec(compile(ast.Module(body=[n], type_ignores=[]), '<const>', 'exec'), ns)
            except Exception:
                pass
        elif isinstance(n, ast.AnnAssign) and n.value is not None and _const(n.value):
            try:
                exec(compile(ast.Module(body=[n], type_ignores=[]), '<const>', 'exec'), ns)
            except Exception:
                pass
    wanted = set(extra) | {'_unique_object', '_reject_constant'}
    nodes = []
    for n in tree.body:
        if isinstance(n, ast.FunctionDef) and n.name in wanted:
            nodes.append(n)
        elif isinstance(n, ast.ClassDef) and (n.name.endswith('Error') or n.name in ('Reject', 'EvidenceError')):
            nodes.append(n)
    if '.' in func:
        cls_name, meth = func.split('.', 1)
        target = None
        for n in tree.body:
            if isinstance(n, ast.ClassDef) and n.name == cls_name:
                for m in n.body:
                    if isinstance(m, ast.FunctionDef) and m.name == meth:
                        target = m
        assert target is not None, func
        nodes.append(target)
        key = meth
    else:
        target = None
        for n in tree.body:
            if isinstance(n, ast.FunctionDef) and n.name == func:
                target = n
                break
        assert target is not None, func
        nodes.append(target)
        key = func
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<fn>', 'exec'), ns)
    return ns


class RegressionTests(unittest.TestCase):
    def _run(self, locs):
        ns = _extract('Harness.__init__')
        ns['fp'] = types.SimpleNamespace(Machine=lambda image, patches: types.SimpleNamespace(
            memory=types.SimpleNamespace(statics={}), slots={}))
        ns['panic_locations'] = lambda image, start, end: locs
        ns['direct_targets'] = lambda image, start, end: [1, 2]
        fake = types.SimpleNamespace()
        for _name in ('on_premium', 'on_grow', 'on_panic', 'on_alloc',
                      'on_alloc_fail', 'on_free', 'on_global', 'on_split_panic'):
            setattr(fake, _name, lambda *a: None)
        image = types.SimpleNamespace(exact_fde=lambda entry: (0, 16))
        ns['__init__'](fake, image)
        return fake.locs
    def test_two_locations_named(self):
        locs = self._run([10, 20])
        self.assertTrue(all(v == {10: 'A', 20: 'B'} for v in locs.values()))
    def test_third_location_rejected(self):
        with self.assertRaises(Exception):
            self._run([10, 20, 30])


if __name__ == '__main__':
    unittest.main()
