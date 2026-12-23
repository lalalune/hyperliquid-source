"""Tests for the node115 gossip response scalar record model
(tools/gossip_response_record.py): relation() must take the exact
byte slice, qword charge/limit, 0/1 mode and exact parameter record
parameters() derives, and forms() an exact qword value. Each check
counts; the run prints "<n> checks pass" on success.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from gossip_response_record import U64, forms, relation  # noqa: E402

CHECKS = [0]
PARAMS = {'readCharge': 1, 'readThreshold': 8, 'markerFloor': 251,
          'someMarker': 1, 'flagCharge': 1, 'flagLimitCondition': 'jae'}
SOURCE = bytes([1, 2, 3, 4, 0])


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
            return [9, 9, 9, 9, 0][index]
        return super().__getitem__(index)


class LyingList(list):
    def __getitem__(self, index):
        return [9, 9, 9, 9, 0][index]


class LyingDict(dict):
    def __getitem__(self, key):
        return dict(PARAMS, readCharge=50)[key]


class IntSubclass(int):
    pass


class LyingStr(str):
    # Validates as 'jae' on the first equality, then compares
    # unequal at the branch, flipping jae semantics to ja.
    def __init__(self, value):
        self.calls = 0

    def __eq__(self, other):
        self.calls += 1
        return self.calls == 1

    __hash__ = str.__hash__


class StrSubclass(str):
    pass


def main():
    # Plain spellings keep working, incl. the wide varint forms.
    check(relation(SOURCE, 0, 0, 0, dict(PARAMS)) == 'ok:1:2:3:4:-|5|0',
          'plain relation')
    check(relation(SOURCE, 1, 0, 100, dict(PARAMS)) == 'ok:1:2:3:4:-|5|5',
          'limited relation')
    check(forms(1)[0] == b'\x01' and forms(U64)[-1][0] == 253,
          'plain forms')
    # Inexact source spellings refused.
    refused(lambda: relation([1, 2, 3, 4, 0], 0, 0, 0, dict(PARAMS)),
            'list source refused')
    refused(lambda: relation(LyingList([1, 2, 3, 4, 0]), 0, 0, 0,
                             dict(PARAMS)), 'list subclass refused')
    refused(lambda: relation(LyingBytes(SOURCE), 0, 0, 0, dict(PARAMS)),
            'bytes subclass refused')
    refused(lambda: relation('\x01\x02\x03\x04\x00', 0, 0, 0,
                             dict(PARAMS)), 'str source refused')
    refused(lambda: relation(bytearray(SOURCE), 0, 0, 0, dict(PARAMS)),
            'bytearray source refused')
    # Inexact mode/qword spellings refused.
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
    # Inexact parameter record refused.
    refused(lambda: relation(SOURCE, 1, 0, 100, LyingDict(PARAMS)),
            'dict subclass parameters refused')
    refused(lambda: relation(SOURCE, 1, 0, 100,
                             dict(PARAMS, readCharge=True)),
            'bool charge refused')
    refused(lambda: relation(SOURCE, 1, 0, 100,
                             dict(PARAMS, readCharge=256)),
            'wide charge refused')
    refused(lambda: relation(SOURCE, 1, 0, 100,
                             dict(PARAMS, flagLimitCondition='jb')),
            'unknown flag condition refused')
    # Exact str only for the flag condition: at charged+4 == limit
    # the 'jae' arm must return e2, so a lying subclass that
    # validates as 'jae' but branches as 'ja' would return ok.
    check(relation(SOURCE, 1, 0, 4, dict(PARAMS)) == 'e2|4|5',
          'jae boundary e2')
    refused(lambda: relation(SOURCE, 1, 0, 4,
                             dict(PARAMS,
                                  flagLimitCondition=LyingStr('ja'))),
            'lying str subclass flag condition refused')
    refused(lambda: relation(SOURCE, 1, 0, 100,
                             dict(PARAMS,
                                  flagLimitCondition=StrSubclass('jae'))),
            'str subclass flag condition refused')
    refused(lambda: relation(SOURCE, 1, 0, 100,
                             {k: v for k, v in PARAMS.items()
                              if k != 'flagCharge'}),
            'missing parameter refused')
    refused(lambda: relation(SOURCE, 1, 0, 100, dict(PARAMS, extra=0)),
            'extra parameter refused')
    # Inexact forms value refused.
    for bad in (True, 1.0, -1, U64 + 1, IntSubclass(1)):
        refused(lambda bad=bad: forms(bad), 'inexact forms value refused')
    print('%d checks pass' % CHECKS[0])



import ast as _ast
from pathlib import Path as _Path
import unittest as _ut


def _load_need():
    # Extract need() by AST: importing the verifier may run it
    # against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "gossip_response_record.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "need"]
    assert len(nodes) == 1
    ns = {"EvidenceError": type("EvidenceError", (Exception,), {})}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "gossip_response_record.py", "exec"), ns)
    return ns


class FrozenRecordTests(_ut.TestCase):
    def test_replay_frozen_integer_modes(self):
        from gossip_response_record import validate
        binary = _Path(__file__).resolve().parents[1] / "artifacts/node/115/hl-node"
        result = validate(binary)
        self.assertEqual(result["cases"], 35692)
        self.assertEqual(result["fixtureSHA256"],
                         "c1c8ae2a3dfc16c6fe46af66e7531b68e6076456dfcc5a77c41717240bc9a291")


class NeedExactTests(_ut.TestCase):
    def test_need_exact(self):
        ns = _load_need()
        for args in [(1, "x"), ("false", "x"), ([1], "x"), (True, 123), (False, None)]:
            with self.assertRaisesRegex(ValueError, "exact bool condition and str message"):
                ns["need"](*args)
        ns["need"](True, "checked fact")


if __name__ == '__main__':
    main()
