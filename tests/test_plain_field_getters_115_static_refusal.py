"""Static exact-int refusal for tools/plain_field_getters_115.py.

The refusal used to format the rejected value with %r, invoking
its __repr__: a raising repr replaced the ValueError with its
own exception, and any repr side effect ran on the refusal path.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from plain_field_getters_115 import getter_a, getter_f  # noqa: E402


def _outer():
    return {"field788": {
        "field30": {"fieldb30": -42, "field1008": 7},
        "field8e8": {"fieldcd0": 3, "fielda70": 4, "fielda78": 9},
        "field928": 11,
    }}


class _RaisingRepr:
    calls = 0

    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")


def test_raising_repr_field_refuses_statically():
    for getter, path, key in ((getter_a, "field30", "fieldb30"),
                              (getter_f, None, "field928")):
        outer = _outer()
        member = outer["field788"]
        fields = member if path is None else member[path]
        fields[key] = _RaisingRepr()
        _RaisingRepr.calls = 0
        out = ["untouched"]
        try:
            getter(outer, out)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed field did not raise")
        assert _RaisingRepr.calls == 0
        assert out == ["untouched"]


def test_well_formed_getters_unchanged():
    out = [None]
    assert getter_a(_outer(), out) == 1 and out[0] == -42
    assert getter_f(_outer(), out) == 1 and out[0] == 11
