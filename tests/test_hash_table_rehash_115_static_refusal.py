"""hash_table_rehash_115 static refusal.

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

class _EvilStr(str):
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

class _EvilFloat(float):
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

def _refuses(fn):
    for cls in (_Evil, _EvilInt, _EvilStr, _EvilFloat):
        cls.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0
    assert _EvilStr.calls == 0 and _EvilFloat.calls == 0


from hash_table_rehash_115 import Node, Table, rehash  # noqa: E402

def _table(head=None, **kw):
    return Table([None] * 4, 4, head, **kw)

def test_bad_values_refuse_statically():
    _refuses(lambda: rehash(_Evil(), 4))
    _refuses(lambda: rehash(_table(embedded=_EvilInt(1)), 4))
    _refuses(lambda: rehash(Table(_Evil(), 4, None), 4))
    _refuses(lambda: rehash(Table([None] * 4, _EvilInt(4), None), 4))
    _refuses(lambda: rehash(_table(), _EvilInt(4)))
    _refuses(lambda: rehash(_table(head=_Evil()), 4))
    _refuses(lambda: rehash(_table(head=Node(_EvilInt(1))), 4))
    # Count/slots mismatch: exact-int count is not rendered either.
    try:
        rehash(Table([None] * 3, 5, None), 4)
    except ValueError as exc:
        assert "5" not in str(exc)
    else:
        raise AssertionError("mismatched count was not refused")

def test_well_formed_unchanged():
    nodes = [Node(h) for h in (5, 9, 2)]
    for a, b in zip(nodes, nodes[1:]):
        a.next = b
    table = _table(head=nodes[0])
    result = rehash(table, 1)
    assert result == {"freed_old_array": True, "bucket_count": 1,
                      "embedded": True}
    chain = []
    cur = table.head
    while cur is not None:
        chain.append(cur.hash_code)
        cur = cur.next
    assert chain == [2, 9, 5]
