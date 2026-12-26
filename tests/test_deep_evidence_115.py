"""Regression: deeply nested evidence render, node #115.

misc_deadlines_115.render and output_flags_115.render validate the
evidence shape by unbounded recursion: an acyclic result nested
thousands of lists deep died with a raw RecursionError instead of
the ValueError every other malformed spelling gets (and json.dumps
behind the check would recurse the same way). Depth is now capped
at 200, like periodic_state_path_115.render.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from misc_deadlines_115 import render as misc_render  # noqa: E402
from output_flags_115 import render as flags_render  # noqa: E402


def _nested(depth):
    value = 1
    for _ in range(depth):
        value = [value]
    return {"a": value}


def _refused(fn):
    try:
        fn()
    except ValueError:
        return True
    return False


def test_misc_deep_evidence_refuses():
    assert _refused(lambda: misc_render(_nested(5000)))


def test_output_flags_deep_evidence_refuses():
    assert _refused(lambda: flags_render(_nested(5000)))


def test_shallow_evidence_still_renders():
    for render in (misc_render, flags_render):
        assert render(_nested(100)).endswith(b"\n")
        assert render({"a": [1, True, None, "x"]}).endswith(b"\n")


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
