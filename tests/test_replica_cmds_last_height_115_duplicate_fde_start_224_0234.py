"""replica-cmds-last-height-115-duplicate-fde-start: regression test (seri224)."""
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

TARGET = Path(__file__).resolve().parents[1] / 'tools/replica_cmds_last_height_115.py'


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
    def _run(self, fdes):
        ns = _extract('bind')
        ns['fixed'] = lambda *a: None
        ns['rip_target'] = lambda data, va, prefix, length: dict(
            (v, t) for v, _p, _l, t in ns['REFERENCES'])[va]
        ns['relative_relocations'] = lambda data: dict(ns['RELOCS'])
        ns['read_va'] = lambda data, va, n: ns['STRINGS'][va]
        ns['glob_dat_symbol'] = lambda data, va: 'opendir'
        ns['location'] = lambda data, va: ('node/src/startup.rs',) + ns['LOCATIONS'][va]
        ns['call_census'] = lambda data, targets, slots: (
            {ns['NEXT_BACK']: [0x543db40, 0x595b726], ns['MAPPER']: [0x543db64],
             ns['COUNT_FILE']: []},
            {0x64e7720: [0x2b41d3c], 0x64e0958: [0x1563bf0, 0x595bb9c]})
        return ns['bind'](b'x', fdes)
    def _fdes(self, dup=False):
        ns = _extract('bind')
        rows = [{'start': s, 'end': e} for s, e in ns['EXTENTS'].items()]
        if dup:
            s0 = next(iter(ns['EXTENTS']))
            rows = [{'start': s0, 'end': ns['EXTENTS'][s0] + 0x100}] + rows
        return rows
    def test_pinned_extents_accepted(self):
        self.assertEqual(self._run(self._fdes())['component'], 'abci')
    def test_duplicate_start_rejected(self):
        with self.assertRaises(Exception):
            self._run(self._fdes(dup=True))


if __name__ == '__main__':
    unittest.main()
