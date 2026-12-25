"""Static unknown-op refusal for tools/mutex_wrappers_115.py.

The refusal used to format the rejected op with %r, invoking
its __repr__: a raising repr replaced the ValueError with its
own exception, and any repr side effect ran on the refusal
path itself.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from mutex_wrappers_115 import lock, run_wrapper  # noqa: E402


class _RaisingRepr:
    calls = 0

    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")


def test_raising_repr_op_refuses_statically():
    _RaisingRepr.calls = 0
    try:
        run_wrapper(_RaisingRepr(), "m", 0, "")
    except ValueError:
        pass
    else:
        raise AssertionError("malformed op did not raise")
    assert _RaisingRepr.calls == 0


def test_well_formed_wrappers_unchanged():
    assert lock("m", 0) == ("ok", [])
    status, events = lock("m", 1, "boom")
    assert status == "fatal"
    assert events[-1] == "abort"
