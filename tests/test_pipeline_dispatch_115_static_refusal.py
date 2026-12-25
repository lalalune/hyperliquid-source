"""Static qword refusal for tools/pipeline_dispatch_115.py.

The refusal used to format the rejected value with %r,
invoking its __repr__: a raising repr replaced the
ValueError with its own exception, and any repr side effect
ran on the refusal path itself.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from pipeline_dispatch_115 import dispatch  # noqa: E402


class _RaisingRepr:
    calls = 0

    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")


def test_raising_repr_flag_and_field_refuse_statically():
    calls = []

    def scan(obj):
        calls.append("scan")

    def prologue(obj, delta, arg2, arg):
        calls.append("prologue")
        return "done"

    for obj, flag in (({0x10: 1}, _RaisingRepr()),
                      ({0x10: _RaisingRepr()}, 0)):
        _RaisingRepr.calls = 0
        calls.clear()
        try:
            dispatch(obj, "arg", flag, scan, prologue)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed qword did not raise")
        assert _RaisingRepr.calls == 0
        assert calls == []


def test_well_formed_dispatch_unchanged():
    seen = []

    def scan(obj):
        seen.append("scan")

    def prologue(obj, delta, arg2, arg):
        seen.append((delta, arg2, arg))
        return "done"

    assert dispatch({0x10: 1}, "arg", 1, scan, prologue) == "done"
    assert seen == ["scan", (0x40, 0x369, "arg")]
