"""Exact-spelling tests for the node #115 options-string parser
0x60c1190 (tools/options_string_parser_115.py).

The native routines read a plain byte string at a byte offset. A
str subclass can override strip/find/slicing/len so the scan reads
different bytes than the value holds, and a bool/float/negative
start spelling aliases or crashes the offset arithmetic; both must
be refused instead of silently modelling a different input.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from options_string_parser_115 import next_token, parse, trim  # noqa: E402


class EvilStr(str):
    """Face bytes are not an options string; strip spells one."""

    def strip(self, chars=None):
        return "a=1"


class EvilInt(int):
    def __lt__(self, other):
        return False


def _refused(fn, *args):
    try:
        fn(*args)
    except TypeError:
        return
    raise AssertionError("non-exact input accepted: %r" % (args,))


def test_plain_inputs_unchanged():
    assert trim("  a=1 \t") == "a=1"
    assert trim("   ") == " "
    assert trim("") == ""
    assert parse("a=1;b={x=2}") == (0, "", {"a": "1", "b": "x=2"})
    assert parse("{a=1}") == (0, "", {"a": "1"})
    assert parse("a=1; =2") == (0, "", {"a": "1", " ": "2"})
    assert parse("a") == (4, "Mismatched key value pair, '=' expected", {})
    assert next_token("1;b=2", 0) == (None, "1", 1)
    assert next_token("{x=1};b=2", 0) == (None, "x=1", 5)
    assert next_token("1", 5) == (None, "", None)


def test_text_must_be_exact_str():
    for bad in (EvilStr("zzz"), b"a=1", None, 1, ["a=1"]):
        _refused(trim, bad)
        _refused(parse, bad)
        _refused(next_token, bad, 0)


def test_start_must_be_exact_non_negative_int():
    for bad in (True, False, 1.0, "0", None, -1, EvilInt(0)):
        _refused(next_token, "1;b=2", bad)


if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    for name, fn in tests:
        fn()
        print("ok:", name)
    print("ALL %d TESTS PASSED" % len(tests))
