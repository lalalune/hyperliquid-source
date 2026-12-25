"""Regression: slot 0x18 (0x609dc40) same-object guard in
tools/delegate_vtable_115.py.

    609dc62: cmpb $0x1,0x2c(%rsi) ; jbe 609dd12   -> return 1
    609dc72: cmp  %rdx,%rdi       ; je  609dd12   -> return 1
    609dc7b: test %rdx,%rdx       ; je  609dde8   -> return 0

Run from the repo root, or from tests/ inside the repo.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / "tools" / "delegate_vtable_115.py").is_file():
    ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))

import delegate_vtable_115 as m  # noqa: E402

ONE = ("return", 1, None)


def test_same_object_returns_one_instead_of_forwarding():
    obj = object()
    for flags in (2, 3, 9, 0xFF, 0x103):
        assert m.configure_option(flags, obj, "x", "x", this=obj) == ONE


def test_same_pointer_value_returns_one():
    ptr = 0x7F0000001000
    assert m.configure_option(3, ptr, "x", "x", this=ptr) == ONE
    assert m.configure_option(3, ptr + (1 << 64), "x", "x", this=ptr) == ONE


def test_distinct_objects_keep_the_later_guards():
    this, other = object(), object()
    assert m.configure_option(3, other, "x", "x", this=this) == \
        ("forward", None, None)
    assert m.configure_option(2, other, "x", "x", this=this) == ONE
    assert m.configure_option(3, other, "a", "b", this=this) == \
        ("return", 0, "id")
    assert m.configure_option(3, None, "x", "x", this=this) == \
        ("return", 0, None)
    assert m.configure_option(3, 0, "x", "x", this=0x1000) == \
        ("return", 0, None)


def test_four_argument_calls_are_unchanged():
    assert m.configure_option(3, object(), "x", "x") == \
        ("forward", None, None)
    assert m.configure_option(3, None, "x", "x") == ("return", 0, None)


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    failed = 0
    for n, f in tests:
        try:
            f()
            print("ok", n)
        except Exception as e:
            failed += 1
            print("FAIL", n, type(e).__name__, e)
    print("%d/%d passed" % (len(tests) - failed, len(tests)))
    sys.exit(bool(failed))
