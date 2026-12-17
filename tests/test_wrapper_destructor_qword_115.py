"""Qword slot-0 compare and null-pointer fields in the wrapper destructor."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from wrapper_destructor_55a20_115 import (
    DERIVED_DESTRUCTOR,
    Subobject,
    Wrapper,
    destroy,
)


def _dispatched():
    calls = []
    return calls, calls.append


def test_slot0_read_at_qword_width():
    sub = Subobject(slot0=DERIVED_DESTRUCTOR + (1 << 64), field_48="a")
    wrapper = Wrapper(sub)
    calls, fn = _dispatched()
    assert destroy(wrapper, fn) == "inlined"
    assert calls == []
    assert wrapper.released == ["a"]


def test_zero_pointer_fields_skip_release():
    sub = Subobject(slot0=DERIVED_DESTRUCTOR, field_48=0, field_38=1 << 64)
    wrapper = Wrapper(sub)
    calls, fn = _dispatched()
    assert destroy(wrapper, fn) == "inlined"
    assert wrapper.released == []
    assert wrapper.base_called_with is sub
