"""fde-extents-nonalloc-section-mapping: regression test (seri223)."""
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

TARGET = Path(__file__).resolve().parents[1] / 'tools/fde_extents.py'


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
    def _run(self, flags):
        ns = _extract('fde_extents')
        secs = [_sec('.eh_frame', 0x3000, 2), _sec('.eh_frame_hdr', 0x2000, 2, offset=16),
                _sec('.text', 0x1000, flags, offset=32)]
        table = [{'fde': 0x3000, 'start': 0x1000, 'index': 0, 'next_index_upper_bound': 0x1010}]
        fdes = [{'fde': 0x3000, 'start': 0x1000, 'end': 0x1008, 'lsda': None}]
        ns['unwind_index'] = lambda data: (secs, table)
        ns['eh_frame_records'] = lambda data, secs=None: ({}, fdes)
        ns['is_int3_fill'] = lambda *a: False
        data = bytearray(64)
        struct.pack_into('<i', data, 20, 0x3000 - 0x2004)
        return ns['fde_extents'](bytes(data))
    def test_alloc_executable_accepted(self):
        summary, ordered, gaps = self._run(6)
        self.assertEqual(summary['fde_records'], 1)
    def test_nonalloc_executable_rejected(self):
        with self.assertRaises(Exception):
            self._run(4)


if __name__ == '__main__':
    unittest.main()
