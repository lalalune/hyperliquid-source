"""Tests for node #115's last-index predicate at 0x5f6afa0.

Each case is a target-grounded expectation read off the verbatim
disassembly in research/work-items/RE-001-last-index-predicate-115/.
Run from the repository root: python3 tests/test_last_index_predicate_115.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from last_index_predicate_115 import (  # noqa: E402
    last_index_predicate, predicate_from_obj)

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-last-index-predicate-115"


def check(name, actual, expected):
    if actual != expected:
        raise AssertionError("%s: got %r, want %r" % (name, actual, expected))


def check_raises(name, fn):
    try:
        got = fn()
    except ValueError:
        return
    except Exception as exc:
        raise AssertionError("%s: got %s, want ValueError"
                             % (name, type(exc).__name__))
    raise AssertionError("%s: got %r, want ValueError" % (name, got))


def main():
    # Link byte zero: returns 0 at once, count never read.
    check("zero link byte", last_index_predicate(0, 5, 1, 6), 0)
    check("zero link byte, last index", last_index_predicate(0, 5, 0, 6), 0)
    # Link byte upper bits ignored, like flag_byte below.
    check("link byte upper bits ignored", last_index_predicate(0x100, 5, 0, 6), 0)
    # Gate: index <= 0 and flag zero returns 0 at once.
    check("index zero, flag zero", last_index_predicate(1, 0, 0, 1), 0)
    check("index negative, flag zero",
          last_index_predicate(1, -3, 0, -2), 0)
    # Flag nonzero rescues a non-positive index.
    check("flag rescues index zero",
          last_index_predicate(1, 0, 0xFF, 1), 1)
    check("flag upper bits ignored",
          last_index_predicate(1, 0, 0x100, 1), 0)
    # Last-index test.
    check("last index hit", last_index_predicate(1, 5, 0, 6), 1)
    check("last index miss", last_index_predicate(1, 4, 0, 6), 0)
    check("beyond last index", last_index_predicate(1, 6, 0, 6), 0)
    check("count one, index zero, flag set",
          last_index_predicate(1, 0, 1, 1), 1)
    # 32-bit wrap: count 0 minus one wraps to the pattern of -1.
    check("wrap count zero index minus one flag set",
          last_index_predicate(1, -1, 1, 0), 1)
    check("wrap count zero index minus one flag zero",
          last_index_predicate(1, -1, 0, 0), 0)
    # Negative count: count -5 minus one is -6; index -6 with flag set.
    check("negative count wrap",
          last_index_predicate(1, -6, 1, -5), 1)
    # Object mapping helper and its guards.
    check("from obj hit",
          predicate_from_obj({"link_byte": 1, "count": 6}, 5, 0), 1)
    for missing in ({"count": 6}, {"link_byte": 1}):
        try:
            predicate_from_obj(missing, 5, 0)
        except KeyError:
            pass
        else:
            raise AssertionError("missing field not rejected: %r" % missing)
    # The count is read only for the final comparison: a zero link
    # byte, or a failed index/flag gate, returns 0 without it.
    check("zero link byte, count absent",
          predicate_from_obj({"link_byte": 0}, 5, 1), 0)
    check("gate fails, count absent",
          predicate_from_obj({"link_byte": 1}, 0, 0), 0)
    # Exact-integer reads: bool/float/str/None must be refused
    # with ValueError, not alias a byte/dword (True -> link/index/
    # flag/count 1) or crash TypeError.
    for bad in (True, 1.0, "1", None):
        check_raises("link %r refused" % (bad,),
                     lambda bad=bad: last_index_predicate(bad, 5, 0, 6))
        check_raises("index %r refused" % (bad,),
                     lambda bad=bad: last_index_predicate(1, bad, 0, 6))
        check_raises("flag %r refused" % (bad,),
                     lambda bad=bad: last_index_predicate(1, 0, bad, 1))
        check_raises("count %r refused" % (bad,),
                     lambda bad=bad: last_index_predicate(1, 5, 0, bad))
        check_raises("obj link %r refused" % (bad,),
                     lambda bad=bad: predicate_from_obj(
                         {"link_byte": bad, "count": 6}, 5, 0))
        check_raises("obj count %r refused" % (bad,),
                     lambda bad=bad: predicate_from_obj(
                         {"link_byte": 1, "count": bad}, 5, 0))
    # Unread arms stay unread: zero link never reads index/flag/
    # count, a positive index never reads the flag, and a failed
    # gate never reads the count.
    check("zero link ignores bad fields",
          last_index_predicate(0, "x", "x", "x"), 0)
    check("positive index ignores bad flag",
          last_index_predicate(1, 5, "x", 6), 1)
    check("failed gate ignores bad count",
          last_index_predicate(1, 0, 0, "x"), 0)
    check("obj zero link ignores bad fields",
          predicate_from_obj({"link_byte": 0, "count": "x"}, "x", "x"), 0)
    # Packet checks: semantic records carry the census and no
    # instruction-level detail.
    records = json.loads((PACKET / "records.json").read_text())
    check("records census",
          records["census"]["predicate_0x5f6afa0"]["direct_calls"],
          ["0x5f6b0e9", "0x5f73880", "0x5f92bce", "0x5f9a0e4"])
    check("records call sites", len(records["call_sites"]), 4)
    if "endbr64" in json.dumps(records):
        raise AssertionError("records carry instruction-level detail")
    # The obj mapping is a modelled object: a dict subclass
    # spells the link byte/count, non-mappings fault raw.
    class LyingDict(dict):
        def __getitem__(self, k):
            return {"link_byte": 1, "count": 3}[k]

        def __contains__(self, k):
            return k in ("link_byte", "count")

    check_raises("lying obj refused",
                 lambda: predicate_from_obj(LyingDict(), 2, 0))
    check_raises("None obj refused",
                 lambda: predicate_from_obj(None, 2, 0))
    check("exact obj still reads",
          predicate_from_obj({"link_byte": 1, "count": 3}, 2, 0), 1)
    # Field keys must be exact str: a str-subclass key hashes and
    # compares equal to the field name, so it must not alias the
    # link byte or the count (missing-field KeyError instead).
    class FieldKey(str):
        pass

    for bad_obj in ({FieldKey("link_byte"): 1, "count": 3},
                    {"link_byte": 1, FieldKey("count"): 2}):
        try:
            predicate_from_obj(bad_obj, 1, 0)
        except KeyError:
            pass
        else:
            raise AssertionError(
                "str-subclass field key not rejected: %r" % (bad_obj,))
    # The count key stays unread on the early-return arms.
    check("zero link ignores subclass count key",
          predicate_from_obj({"link_byte": 0, FieldKey("count"): 2}, 1, 0), 0)
    check("failed gate ignores subclass count key",
          predicate_from_obj({"link_byte": 1, FieldKey("count"): 2}, 0, 0), 0)
    # Refusal is static: a rejected value whose __repr__ raises
    # must still surface as ValueError, not the repr's exception.
    class ExplodingRepr:
        def __repr__(self):
            raise RuntimeError("boom")

    for name, fn in (
            ("link exploding repr",
             lambda: last_index_predicate(ExplodingRepr(), 5, 0, 6)),
            ("index exploding repr",
             lambda: last_index_predicate(1, ExplodingRepr(), 0, 6)),
            ("flag exploding repr",
             lambda: last_index_predicate(1, 0, ExplodingRepr(), 1)),
            ("count exploding repr",
             lambda: last_index_predicate(1, 5, 0, ExplodingRepr())),
            ("obj count exploding repr",
             lambda: predicate_from_obj(
                 {"link_byte": 1, "count": ExplodingRepr()}, 5, 0))):
        check_raises(name, fn)
    check("control after exploding repr",
          last_index_predicate(1, 5, 0, 6), 1)
    print("OK: checks passed")


if __name__ == "__main__":
    main()
