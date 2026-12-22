"""Tests for the node115 gossip rpc request scalar model
(tools/gossip_rpc_request.py): relation() must take the exact byte
slice, qword charge/limit, 0/1 mode and exact parameter record
parameters() derives, and forms() an exact qword value at an exact
32/64 width. Each check counts; the run prints "<n> checks pass".
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from gossip_rpc_request import U64, forms, relation  # noqa: E402

CHECKS = [0]
PARAMS = {'charge32': 4, 'charge64': 8, 'threshold32': 8,
          'threshold64': 8, 'markerFloor': 251}
SOURCE = bytes([0, 2, 3])

def check(condition, label):
    assert condition, label
    CHECKS[0] += 1

def refused(fn, label):
    try:
        fn()
    except ValueError:
        CHECKS[0] += 1
        return
    raise AssertionError(label)

class LyingBytes(bytes):
    def __getitem__(self, index):
        if isinstance(index, int):
            return 2
        return super().__getitem__(index)

class LyingDict(dict):
    def __getitem__(self, key):
        return dict(PARAMS, charge32=50)[key]

class IntSubclass(int):
    pass

def main():
    check(relation(SOURCE, 0, 0, 0, dict(PARAMS)) == 'v0:2:3|3|0',
          'plain relation')
    check(relation(SOURCE, 1, 0, 100, dict(PARAMS)) == 'v0:2:3|3|20',
          'limited relation')
    check(forms(1, 32)[0] == b'\x01' and forms(U64, 64)[-1][0] == 253,
          'plain forms')
    refused(lambda: relation([0, 2, 3], 0, 0, 0, dict(PARAMS)),
            'list source refused')
    refused(lambda: relation(LyingBytes(b'\x01'), 0, 0, 0, dict(PARAMS)),
            'bytes subclass refused')
    refused(lambda: relation(bytearray(SOURCE), 0, 0, 0, dict(PARAMS)),
            'bytearray source refused')
    for bad in (True, 2, -1, 1.0, IntSubclass(1)):
        refused(lambda bad=bad: relation(SOURCE, bad, 0, 100,
                                         dict(PARAMS)),
                'inexact limited refused')
    for bad in (True, 0.5, -1, U64 + 1, IntSubclass(0)):
        refused(lambda bad=bad: relation(SOURCE, 1, bad, 100,
                                         dict(PARAMS)),
                'inexact charged refused')
        refused(lambda bad=bad: relation(SOURCE, 1, 0, bad,
                                         dict(PARAMS)),
                'inexact limit refused')
    refused(lambda: relation(SOURCE, 1, 0, 100, LyingDict(PARAMS)),
            'dict subclass params refused')
    refused(lambda: relation(SOURCE, 1, 0, 100,
                             dict(PARAMS, charge32=True)),
            'bool charge refused')
    refused(lambda: relation(SOURCE, 1, 0, 100,
                             dict(PARAMS, charge32=256)),
            'wide charge refused')
    refused(lambda: relation(SOURCE, 1, 0, 100,
                             dict(PARAMS, markerFloor=1 << 32)),
            'wide markerFloor refused')
    refused(lambda: relation(SOURCE, 1, 0, 100,
                             {k: v for k, v in PARAMS.items()
                              if k != 'charge64'}),
            'missing parameter refused')
    refused(lambda: relation(SOURCE, 1, 0, 100, dict(PARAMS, extra=0)),
            'extra parameter refused')
    for bad in (True, 1.0, -1, U64 + 1, IntSubclass(1)):
        refused(lambda bad=bad: forms(bad, 64),
                'inexact forms value refused')
    for bad in (True, 32.0, 16, IntSubclass(32)):
        refused(lambda bad=bad: forms(1, bad),
                'inexact forms width refused')
    class FieldStr(str):
        pass

    # A str-subclass key hash-equals the parameter name, so set
    # equality spelled each field through a key parameters()
    # never derived.
    for field in PARAMS:
        bad = {FieldStr(k) if k == field else k: v
               for k, v in PARAMS.items()}
        refused(lambda bad=bad: relation(SOURCE, 1, 0, 100, bad),
                'str-subclass parameter key refused')
    check(relation(SOURCE, 1, 0, 100, dict(PARAMS)) == 'v0:2:3|3|20',
          'exact parameter keys still relate')
    print('%d checks pass' % CHECKS[0])


import ast as _ast
from pathlib import Path as _Path
import unittest as _ut


def _load_need():
    # Extract need() by AST: importing the verifier may run it
    # against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "gossip_rpc_request.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "need"]
    assert len(nodes) == 1
    ns = {"EvidenceError": type("EvidenceError", (Exception,), {})}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "gossip_rpc_request.py", "exec"), ns)
    return ns


class NeedExactTests(_ut.TestCase):
    def test_need_exact(self):
        ns = _load_need()
        for args in [(1, "x"), ("false", "x"), ([1], "x"), (True, 123), (False, None)]:
            with self.assertRaisesRegex(ValueError, "exact bool condition and str message"):
                ns["need"](*args)
        ns["need"](True, "checked fact")


if __name__ == '__main__':
    main()
