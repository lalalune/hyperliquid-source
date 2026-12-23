"""Static exact-integer refusal for tools/two_list_aggregate_115.py.

_exact formatted the rejected value with %r, invoking its
__repr__: a raising repr replaced the ValueError with its own
exception, and any repr side effect ran on the refusal path.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from two_list_aggregate_115 import (  # noqa: E402
    Payload, aggregate, element_terms, refresh, threshold_check)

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
        raise AssertionError("malformed value did not raise ValueError")
    assert _Evil.calls == 0 and _EvilInt.calls == 0

def test_bad_payload_term_refuses_statically():
    _refuses(lambda: element_terms(Payload(_Evil(), 0, 0)))
    _refuses(lambda: element_terms(Payload(0, _EvilInt(1), 0)))
    _refuses(lambda: aggregate([Payload(0, 0, _Evil())], []))

def test_bad_consumer_fields_refuse_statically():
    _refuses(lambda: refresh(_Evil(), True))
    _refuses(lambda: threshold_check(_Evil(), 0, 0, 0, 0, 0))
    _refuses(lambda: threshold_check(1, 0, 0, 0, _EvilInt(1), 0))

def test_well_formed_unchanged():
    assert element_terms(Payload(1, 2, 3)) == 6
    assert aggregate([Payload(1, 2, 3)], [Payload(4, 0, 0)],
                     Payload(1, 0, 0)) == 9
    assert aggregate([Payload(1, 2, 3)], []) == 6
    assert refresh(7, False) == {"cached_total": 7,
                                  "list2_nonempty": False}
    assert threshold_check(10, 0, 0, 0, 4, 6) is True
    assert threshold_check(0, 0, 0, 0, 0, 0) is False
