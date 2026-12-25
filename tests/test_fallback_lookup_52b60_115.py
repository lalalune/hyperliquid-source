"""Tests for the node #115 three-stage fallback lookup model
(0x5d52b60).

Target-grounded expectations: the callee argument order, the
callee-first priority, the array entry selected by the same
index, the default fallback, and the input guards. Run from
the repository root:

    python3 tests/test_fallback_lookup_52b60_115.py
"""

import sys
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from fallback_lookup_52b60_115 import (
    ARRAY_FIELD_OFFSET, CALLEE, DEFAULT_FIELD_OFFSET, fallback_lookup)

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)



def test_pointer_slots_read_at_qword_width():
    obj = {"array_0xd10": [1 << 64, (1 << 64) + 0x8000],
           "default_0xd08": (1 << 64) + 0x9000}
    seen = []
    def miss(query, index):
        seen.append(query)
        return 1 << 64  # wide-zero callee result is null
    # Wide-zero entry falls through to the masked default.
    assert fallback_lookup(obj, (1 << 64) + 0x7000, 0, miss) == 0x9000
    assert seen == [0x7000]
    assert fallback_lookup(obj, "q", 1, miss) == 0x8000
    assert fallback_lookup(
        obj, "q", 0, lambda q, i: (1 << 64) + 0x6000) == 0x6000
    # Wide-zero array pointer is the null array pointer: the
    # modelled ValueError, not a subscript TypeError.
    try:
        fallback_lookup({"array_0xd10": 1 << 64,
                         "default_0xd08": "d"},
                        "q", 0, lambda q, i: None)
        raise AssertionError("wide-zero array did not raise")
    except ValueError:
        pass
    # Wide-zero object pointer is the null object: a callee hit
    # still returns (the object is never read there), and a
    # callee miss raises the modelled ValueError, not a
    # subscript TypeError.
    assert fallback_lookup(1 << 64, "q", 0,
                           lambda q, i: "hit") == "hit"
    for null_obj in (0, 1 << 64):
        try:
            fallback_lookup(null_obj, "q", 0, lambda q, i: None)
            raise AssertionError("wide-zero object did not raise")
        except ValueError:
            pass

def main():
    calls = []

    def callee_hit(query, index):
        calls.append(("callee", query, index))
        return "callee-result"

    def callee_miss(query, index):
        calls.append(("callee", query, index))
        return None

    # 1. Callee hit: returned at once, array/default never read.
    # The array is None here on purpose: a read would raise.
    calls.clear()
    result = fallback_lookup(
        {"array_0xd10": None, "default_0xd08": "default"},
        "query", 2, callee_hit)
    check("callee hit returns callee result", result == "callee-result")
    check("callee argument order",
          calls == [("callee", "query", 2)])
    check("callee address constant", CALLEE == 0x5D8CE30)

    # 2. Callee miss, array hit: the entry at the same index.
    calls.clear()
    result = fallback_lookup(
        {"array_0xd10": ["a0", "a1", "a2"], "default_0xd08": "default"},
        "query", 2, callee_miss)
    check("array hit returns entry at index", result == "a2")
    check("array path still calls callee first",
          calls == [("callee", "query", 2)])
    check("array field offset", ARRAY_FIELD_OFFSET == 0xD10)

    # 3. Callee miss, array entry null: the default slot.
    result = fallback_lookup(
        {"array_0xd10": [None, "a1"], "default_0xd08": "default"},
        "query", 0, callee_miss)
    check("array miss falls back to default", result == "default")

    # 4. All three miss: the default slot itself is null.
    result = fallback_lookup(
        {"array_0xd10": [None], "default_0xd08": None},
        "query", 0, callee_miss)
    check("null default returns null", result is None)
    check("default field offset", DEFAULT_FIELD_OFFSET == 0xD08)

    # 5. Index 0 and the last entry both resolve by position.
    result = fallback_lookup(
        {"array_0xd10": ["first", "second"], "default_0xd08": "default"},
        "query", 0, callee_miss)
    check("index 0 selects first entry", result == "first")
    result = fallback_lookup(
        {"array_0xd10": ["first", "second"], "default_0xd08": "default"},
        "query", 1, callee_miss)
    check("index 1 selects second entry", result == "second")

    # 6. Input guards: the object is read only on the miss
    # paths, so a null object with a callee hit returns the
    # callee result; a null object on a callee miss raises
    # after the callee call, and a null array pointer on the
    # miss path raises too.
    calls.clear()
    result = fallback_lookup(None, "query", 2, callee_hit)
    check("null object callee hit returns callee result",
          result == "callee-result")
    check("null object callee hit still calls callee",
          calls == [("callee", "query", 2)])
    calls.clear()
    try:
        fallback_lookup(None, "query", 0, callee_miss)
        check("null object raises", False)
    except ValueError:
        check("null object raises", True)
    check("null object miss calls callee first",
          calls == [("callee", "query", 0)])
    try:
        fallback_lookup({"array_0xd10": None, "default_0xd08": "d"},
                        "query", 0, callee_miss)
        check("null array raises", False)
    except ValueError:
        check("null array raises", True)

    # 7. A negative index is out of range for the pointer array:
    # it must raise like a too-large index, not wrap to the last
    # entry the way Python list indexing would.
    try:
        fallback_lookup({"array_0xd10": ["a0", "a1", "a2"],
                         "default_0xd08": "default"},
                        "query", -1, callee_miss)
        check("negative index raises", False)
    except IndexError:
        check("negative index raises", True)

    # 8. The index is the rdx qword: 2**64 + 1 reaches the callee
    # and the array as index 1.
    calls.clear()
    result = fallback_lookup(
        {"array_0xd10": ["a0", "a1", "a2"], "default_0xd08": "default"},
        "query", (1 << 64) + 1, callee_miss)
    check("index read at qword width", result == "a1")
    check("callee sees masked index", calls == [("callee", "query", 1)])

    # The entry load at 0x5d52b97 is (%rax,%rbx,8): the scaled
    # offset wraps at 64 bits, dropping index bits 61-63. The
    # callee still receives the unscaled index qword.
    for high in (1 << 61, 1 << 62, 1 << 63, 7 << 61):
        calls.clear()
        result = fallback_lookup(
            {"array_0xd10": ["a0", "a1", "a2"],
             "default_0xd08": "default"},
            "query", high + 1, callee_miss)
        check("scaled index wraps to entry 1", result == "a1")
        check("callee sees unscaled index",
              calls == [("callee", "query", high + 1)])
    try:
        fallback_lookup({"array_0xd10": ["a0", "a1", "a2"],
                         "default_0xd08": "default"},
                        "query", (1 << 61) + 3, callee_miss)
        check("wrapped out-of-range index raises", False)
    except IndexError:
        check("wrapped out-of-range index raises", True)

    # 9. Exact ints only: an int subclass masks through its
    # own __and__ (index), slips past the qword mask (query),
    # or passes as a non-null pointer slot (callee result).
    class Spelling(int):
        def __and__(self, other):
            return int.__and__(self, other) + 1

    for label, thunk in [
        ("subclass index raises", lambda: fallback_lookup(
            {"array_0xd10": ["a0", "a1"], "default_0xd08": "d"},
            "query", Spelling(0), callee_miss)),
        ("subclass query raises", lambda: fallback_lookup(
            {"array_0xd10": ["a0"], "default_0xd08": "d"},
            Spelling((1 << 64) + 5), 0, callee_miss)),
        ("subclass callee result raises", lambda: fallback_lookup(
            {"array_0xd10": ["a0"], "default_0xd08": "d"},
            "query", 0, lambda q, i: Spelling(0))),
        ("subclass array entry raises", lambda: fallback_lookup(
            {"array_0xd10": [Spelling(0)], "default_0xd08": "d"},
            "query", 0, callee_miss)),
    ]:
        try:
            thunk()
        except ValueError:
            check(label, True)
        else:
            check(label, False)

    print("%d checks pass" % len(CHECKS))


def test_inexact_shapes_refuse():
    # The object record and the +0xd10 pointer array are the
    # documented plain dict/list: a dict subclass spells the
    # slots it yields, a list object crashes raw on its field
    # read, a dict/string/tuple array aliases the entry list,
    # and a float pointer spelling aliases the qword it hashes
    # equal to. All refuse with ValueError; the callee-hit arm
    # still never reads the object.
    class LyingDict(dict):
        def __getitem__(self, key):
            return {"array_0xd10": ["spelled"],
                    "default_0xd08": "d"}[key]

    class LyingList(list):
        def __getitem__(self, index):
            return "spelled"

    miss = lambda q, i: None
    hit = lambda q, i: "hit"
    lying = LyingDict({"array_0xd10": ["real"], "default_0xd08": "d"})
    assert fallback_lookup(lying, "q", 0, hit) == "hit"
    assert fallback_lookup(["x"], "q", 0, hit) == "hit"
    seen = []
    for thunk in [
        lambda: fallback_lookup(lying, "q", 0, miss),
        lambda: fallback_lookup(["x"], "q", 0, miss),
        lambda: fallback_lookup({"array_0xd10": {0: "x"},
                                  "default_0xd08": "d"}, "q", 0, miss),
        lambda: fallback_lookup({"array_0xd10": "ab",
                                  "default_0xd08": "d"}, "q", 0, miss),
        lambda: fallback_lookup({"array_0xd10": ("x",),
                                  "default_0xd08": "d"}, "q", 0, miss),
        lambda: fallback_lookup({"array_0xd10": LyingList(["real"]),
                                  "default_0xd08": "d"}, "q", 0, miss),
        lambda: fallback_lookup({"array_0xd10": ["x"],
                                  "default_0xd08": "d"}, "q", 0,
                                 lambda q, i: 0.0),
        lambda: fallback_lookup({"array_0xd10": [1.5],
                                  "default_0xd08": "d"}, "q", 0, miss),
        lambda: fallback_lookup({"array_0xd10": [None],
                                  "default_0xd08": 2.5}, "q", 0, miss),
        lambda: fallback_lookup({"array_0xd10": ["x"],
                                  "default_0xd08": "d"}, 1.0, 0,
                                 lambda q, i: seen.append(q) or None),
        lambda: fallback_lookup({"array_0xd10": ["x"],
                                  "default_0xd08": "d"}, "q", 0, None),
    ]:
        try:
            thunk()
            raise AssertionError("inexact shape did not raise")
        except ValueError:
            pass
    assert seen == []
    # Missing-field KeyError fault mirroring is unchanged.
    try:
        fallback_lookup({"default_0xd08": "d"}, "q", 0, miss)
        raise AssertionError("missing field did not raise")
    except KeyError:
        pass


def test_object_slots_read_from_exact_stored_keys():
    # A str-subclass key hash-equals the documented slot name,
    # so subscripting spelled the array/default slot from a
    # field nobody stored under that name.
    class SubStr(str):
        pass

    def miss(q, i):
        return None
    for obj in ({SubStr("array_0xd10"): ["x"],
                 "default_0xd08": "d"},
                {"array_0xd10": [None],
                 SubStr("default_0xd08"): "d"}):
        try:
            fallback_lookup(obj, "q", 0, miss)
        except KeyError:
            pass
        else:
            raise AssertionError("str-subclass slot key accepted")
    # Unread arms stay unread: the default slot is not loaded
    # when the array entry hits, however its key is spelled,
    # and the object is not read on a callee hit.
    assert fallback_lookup(
        {"array_0xd10": ["x"], SubStr("default_0xd08"): "d"},
        "q", 0, miss) == "x"
    assert fallback_lookup(
        {SubStr("array_0xd10"): ["x"]}, "q", 0,
        lambda q, i: "hit") == "hit"


def test_complex_spellings_refuse():
    # A complex spelling aliases the qword it hashes/compares
    # equal to exactly as a float does: 0j is not the null
    # qword (so it must not return as a live callee result,
    # array entry, or default) and 1+0j is not pointer 1 (so
    # it must not reach the callee as the query qword).
    miss = lambda q, i: None
    seen = []
    for thunk in [
        lambda: fallback_lookup({"array_0xd10": ["x"],
                                  "default_0xd08": "d"}, "q", 0,
                                 lambda q, i: 0j),
        lambda: fallback_lookup({"array_0xd10": [1 + 0j],
                                  "default_0xd08": "d"}, "q", 0, miss),
        lambda: fallback_lookup({"array_0xd10": [None],
                                  "default_0xd08": 0j}, "q", 0, miss),
        lambda: fallback_lookup({"array_0xd10": ["x"],
                                  "default_0xd08": "d"}, 1 + 0j, 0,
                                 lambda q, i: seen.append(q) or None),
        lambda: fallback_lookup({"array_0xd10": ["x"],
                                  "default_0xd08": "d"}, "q", 0,
                                 lambda q, i: Decimal(0)),
        lambda: fallback_lookup({"array_0xd10": [Fraction(1)],
                                  "default_0xd08": "d"}, "q", 0, miss),
        lambda: fallback_lookup({"array_0xd10": [None],
                                  "default_0xd08": Decimal(0)}, "q", 0, miss),
        lambda: fallback_lookup({"array_0xd10": ["x"],
                                  "default_0xd08": "d"}, Fraction(1), 0,
                                 lambda q, i: seen.append(q) or None),
    ]:
        try:
            thunk()
            raise AssertionError("complex spelling did not raise")
        except ValueError:
            pass
    assert seen == []


if __name__ == "__main__":
    main()
    test_pointer_slots_read_at_qword_width()
    test_inexact_shapes_refuse()
    test_object_slots_read_from_exact_stored_keys()
    test_complex_spellings_refuse()
