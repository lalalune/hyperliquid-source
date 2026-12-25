"""Static refusal for tools/hash_table_find_insert_115.py.

Refusals formatted the rejected value with %r, invoking its
__repr__: a raising repr replaced the ValueError with its own
exception, and any repr side effect ran on the refusal path.
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

class _Evil:
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

class _EvilInt(int):
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

def _refuses(fn):
    _Evil.calls = 0
    _EvilInt.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0

from hash_table_find_insert_115 import Node, Table, find_or_insert  # noqa: E402

def test_bad_values_refuse_statically():
    _refuses(lambda: Table(_EvilInt(4)))
    _refuses(lambda: Node(_Evil(), 1))
    _refuses(lambda: find_or_insert(
        Table(4), _Evil(), 1, lambda bc, ec, one: (False, bc)))

def test_well_formed_unchanged():
    table = Table(4)
    node, inserted = find_or_insert(
        table, b"a", 5, lambda bc, ec, one: (False, bc))
    assert inserted and node.key == b"a"
    again, inserted = find_or_insert(
        table, b"a", 5, lambda bc, ec, one: (False, bc))
    assert not inserted and again is node
