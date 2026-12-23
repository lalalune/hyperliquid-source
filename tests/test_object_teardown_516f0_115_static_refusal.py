"""Static refusal for tools/object_teardown_516f0_115.py.

The shape/qword refusals formatted the rejected value with %r,
invoking its __repr__: a raising repr replaced the ValueError
with its own exception, and any repr side effect ran on the
refusal path. The internal member name is still included.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from object_teardown_516f0_115 import (  # noqa: E402
    String, empty_obj, object_teardown)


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


def _refuses_statically(mutate):
    _Evil.calls = 0
    _EvilInt.calls = 0
    obj = empty_obj()
    mutate(obj)
    try:
        object_teardown(obj)
    except ValueError:
        pass
    else:
        raise AssertionError("malformed member did not raise")
    assert _Evil.calls == 0
    assert _EvilInt.calls == 0


def test_bad_members_refuse_statically():
    # Not a String / is_heap not a bool / heap pointer not a qword.
    _refuses_statically(lambda o: o.update(str_160=_Evil()))
    _refuses_statically(
        lambda o: o.update(str_160=String(0x1000, 4, _Evil())))
    _refuses_statically(
        lambda o: o.update(str_160=String(_EvilInt(0x1000), 4, True)))
    # Buffer not a (begin, end) tuple / begin not a qword.
    _refuses_statically(lambda o: o.update(buf_110=_Evil()))
    _refuses_statically(lambda o: o.update(buf_110=(_Evil(), 0)))
    # Elements not a plain list; element not a plain dict.
    _refuses_statically(lambda o: o.update(elems_e0=_Evil()))
    _refuses_statically(lambda o: o.update(elems_e0=[_Evil()]))
    # Chain node not a Node.
    _refuses_statically(lambda o: o.update(list_a8=_Evil()))


def test_well_formed_unchanged():
    assert object_teardown(empty_obj()) == []
    obj = empty_obj()
    obj["str_160"] = String(0x1000, 4, True)
    obj["buf_110"] = (0x2000, 0x2010)
    assert object_teardown(obj) == [
        ("delete", 0x1000, 5), ("delete", 0x2000, 0x10)]
