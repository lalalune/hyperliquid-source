"""Regression test: the default-buffer callee is recorded in events.

StepFill documents that each callee is recorded in ``events`` in call
order, but the default-provider path called ``default_buffer``
directly, so a successful default-provider fill left no
``"default_buffer"`` entry between the inner advance/valid calls and
the returned slice. Runs under plain python3 like the sibling tests.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from memtable_iterator_step_fill_115 import StepFill  # noqa: E402


def test_default_buffer_recorded_in_event_order():
    m = StepFill(
        known_step=True,
        perf_byte=0,
        inner_advance=lambda: None,
        inner_valid=lambda: True,
        predicate_known=True,
        width=0,
        provider_default=True,
        default_buffer=lambda: bytes([5]) + b"hello",
    )
    ok, out = m.run()
    assert ok and out == (1, 5, 0x100)
    assert m.events == ["inner_advance", "inner_valid", "default_buffer"]


def test_missing_default_buffer_refuses_without_event():
    m = StepFill(
        known_step=True,
        perf_byte=0,
        inner_advance=lambda: None,
        inner_valid=lambda: True,
        predicate_known=True,
        width=0,
        provider_default=True,
    )
    try:
        m.run()
    except ValueError:
        pass
    else:
        raise AssertionError("missing default_buffer accepted")
    assert "default_buffer" not in m.events


def main():
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for fn in tests:
        fn()
        print("ok", fn.__name__)
    print("%d tests passed" % len(tests))
    return 0


if __name__ == "__main__":
    sys.exit(main())
