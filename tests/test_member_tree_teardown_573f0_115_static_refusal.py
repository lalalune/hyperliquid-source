"""Static refusal for tools/member_tree_teardown_573f0_115.py.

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

def _refuses(fn):
    _Evil.calls = 0
    _EvilInt.calls = 0
    _EvilStr.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0
    assert _EvilStr.calls == 0

from member_tree_teardown_573f0_115 import teardown  # noqa: E402

def _node(string):
    return {"next": None, "child": None, "string": string}

def test_bad_values_refuse_statically():
    _refuses(lambda: teardown(1, {1: _node(("x", _EvilInt(1)))}))
    _refuses(lambda: teardown(_Evil(), {}))
    _refuses(lambda: teardown(1, _Evil()))
    _refuses(lambda: teardown(1, {1: _node(_Evil())}))
    _refuses(lambda: teardown(1, {1: _node((_EvilStr("x"), None))}))
    _refuses(lambda: teardown(1, {1: _Evil()}))

def test_well_formed_unchanged():
    assert teardown(None, {}) == []
    assert teardown(0, {}) == []
    nodes = {1: {"next": None, "child": 2, "string": ("a", None)},
             2: _node(("b", 4))}
    assert teardown(1, nodes) == [
        ("member_call", 2, 0x5D35C30),
        ("dispose_string", 2, "manual", "sized", 5),
        ("free_node", 2, 0x58),
        ("member_call", 1, 0x5D35C30),
        ("dispose_string", 1, "manual", "short"),
        ("free_node", 1, 0x58),
    ]
