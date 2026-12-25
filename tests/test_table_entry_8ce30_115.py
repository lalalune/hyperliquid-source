"""Tests for the node #115 indexed table entry model
(0x5d8ce30).

Target-grounded expectations: the empty-table rule, the
16-byte-stride positional selection, the sole consumer's
argument setup, and the input guards. Run from the
repository root:

    python3 tests/test_table_entry_8ce30_115.py
"""

import sys
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from table_entry_8ce30_115 import (
    CONSUMER_ROUTINE, CONSUMER_SITE, ENTRY_STRIDE,
    TABLE_BEGIN_OFFSET, TABLE_END_OFFSET, table_entry)

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


def main():
    shared = ["e0", "e1", "e2"]

    # 1. Empty table: begin is end, so null, whatever the index.
    result = table_entry(
        {"table_begin_0x988": shared, "table_end_0x990": shared}, 2)
    check("empty table returns null", result is None)
    result = table_entry(
        {"table_begin_0x988": None, "table_end_0x990": None}, 0)
    check("both slots null returns null", result is None)

    # 2. Positional selection: index 0, 1 and the last entry.
    result = table_entry(
        {"table_begin_0x988": shared, "table_end_0x990": ["other"]}, 0)
    check("index 0 selects first entry", result == "e0")
    result = table_entry(
        {"table_begin_0x988": shared, "table_end_0x990": ["other"]}, 1)
    check("index 1 selects second entry", result == "e1")
    result = table_entry(
        {"table_begin_0x988": shared, "table_end_0x990": ["other"]}, 2)
    check("index 2 selects last entry", result == "e2")

    # 3. The table is not written: the entry list is unchanged.
    entries = ["a", "b"]
    table_entry(
        {"table_begin_0x988": entries, "table_end_0x990": ["x"]}, 1)
    check("table unchanged after lookup", entries == ["a", "b"])

    # 4. Pinned constants: offsets, stride, consumer site.
    check("table begin offset", TABLE_BEGIN_OFFSET == 0x988)
    check("table end offset", TABLE_END_OFFSET == 0x990)
    check("entry stride", ENTRY_STRIDE == 16)
    check("consumer routine", CONSUMER_ROUTINE == 0x5D52B60)
    check("consumer site", CONSUMER_SITE == 0x5D52B76)

    # 5. Input guards: null owner, null base with a non-equal
    # end, negative and out-of-range indices all raise.
    for owner, index, name in (
            (None, 0, "null owner raises"),
            ({"table_begin_0x988": None,
              "table_end_0x990": ["x"]}, 0, "null base raises"),
            ({"table_begin_0x988": shared,
              "table_end_0x990": ["x"]}, -1, "negative index raises"),
            ({"table_begin_0x988": shared,
              "table_end_0x990": ["x"]}, 3, "out-of-range index raises")):
        try:
            table_entry(owner, index)
            check(name, False)
        except ValueError:
            check(name, True)

    # 6. The index is the rsi qword: 2**64 + 1 selects entry 1.
    result = table_entry(
        {"table_begin_0x988": shared, "table_end_0x990": ["other"]},
        (1 << 64) + 1)
    check("index read at qword width", result == "e1")

    # 0x5d8ce44 is shl $0x4,%rsi: the top four index bits leave the
    # qword byte offset, so they never select a different entry.
    other = {"table_begin_0x988": shared, "table_end_0x990": ["other"]}
    for high in (1 << 60, 1 << 61, 1 << 63, 0xF << 60,
                 (1 << 64) + (1 << 60)):
        for low, expected in enumerate(shared):
            check("index bits 60..63 shifted out",
                  table_entry(other, high + low) == expected)
    # Bit 59 survives the shift, and so does -1 (offset -16).
    for index in (1 << 59, (1 << 60) - 1, (1 << 60) + 3, -1):
        try:
            table_entry(other, index)
        except ValueError:
            check("wrapped offset outside the table raises", True)
        else:
            check("wrapped offset outside the table raises", False)

    # Native-width entry/owner spellings: the entry load is one
    # qword, opaque tokens pass through, qword-zero owner is null.
    wide = [(1 << 64) + 7, "token"]
    check("entry qword masked",
          table_entry({"table_begin_0x988": wide,
                       "table_end_0x990": ["other"]}, 0) == 7)
    check("opaque entry token unchanged",
          table_entry({"table_begin_0x988": wide,
                       "table_end_0x990": ["other"]}, 1) == "token")
    for bad_owner, bad_entry in ((0, None), (1 << 64, None),
                                 (None, True)):
        try:
            if bad_entry is None:
                table_entry(bad_owner, 0)
            else:
                table_entry({"table_begin_0x988": [bad_entry],
                             "table_end_0x990": ["other"]}, 0)
            check("null owner / bool entry refused", False)
        except ValueError:
            check("null owner / bool entry refused", True)

    # Non-list table bases must not alias entry loads.
    for bad_begin in ("abc", b"\x01\x02", {0: 123}, (11, 22)):
        try:
            table_entry({"table_begin_0x988": bad_begin,
                         "table_end_0x990": ["x"]}, 0)
            check("non-list table base refused", False)
        except ValueError:
            check("non-list table base refused", True)

    # The owner is the exact slot dict, the index an exact qword,
    # and an entry an exact qword or opaque token: lying
    # subclasses must not invent slots, indices, or entry values.
    class LyingOwner(dict):
        def __getitem__(self, key):
            return ["invented"]

    class LyingIndex(int):
        def __new__(cls, real, invented):
            obj = int.__new__(cls, real)
            obj.invented = invented
            return obj
        def __and__(self, mask):
            return self.invented

    class LyingEntry(int):
        def __and__(self, mask):
            return 999

    class LyingToken(str):
        def __eq__(self, other):
            return True

    good = {"table_begin_0x988": shared, "table_end_0x990": ["x"]}
    for owner, index, name in (
            (LyingOwner(good), 0, "lying owner subclass refused"),
            (["table_begin_0x988"], 0, "list owner refused"),
            ("owner", 0, "str owner refused"),
            (0x1000, 0, "nonzero integer owner refused"),
            (good, True, "bool index refused"),
            (good, LyingIndex(2, 0), "lying index subclass refused"),
            ({"table_begin_0x988": [LyingEntry(5)],
              "table_end_0x990": ["x"]}, 0,
             "lying entry subclass refused"),
            ({"table_begin_0x988": [LyingToken("e0")],
              "table_end_0x990": ["x"]}, 0,
             "lying entry token refused"),
            ({"table_begin_0x988": [1.0],
              "table_end_0x990": ["x"]}, 0,
             "float entry refused"),
            ({"table_begin_0x988": [1 + 0j],
              "table_end_0x990": ["x"]}, 0,
             "complex entry refused"),
            ({"table_begin_0x988": [Decimal(1)],
              "table_end_0x990": ["x"]}, 0,
             "Decimal entry refused"),
            ({"table_begin_0x988": [Decimal(0)],
              "table_end_0x990": ["x"]}, 0,
             "Decimal null entry refused"),
            ({"table_begin_0x988": [Fraction(1, 1)],
              "table_end_0x990": ["x"]}, 0,
             "Fraction entry refused")):
        try:
            table_entry(owner, index)
            check(name, False)
        except ValueError:
            check(name, True)
    check("exact owner/index/entry unchanged",
          table_entry(good, 1) == "e1")

    # A str-subclass key hash-equals the documented slot name,
    # so subscripting spelled the begin/end pointer (even an
    # empty table, when both spellings held the same list).
    class SubStr(str):
        pass

    for owner in ({SubStr("table_begin_0x988"): shared,
                   "table_end_0x990": shared},
                  {"table_begin_0x988": shared,
                   SubStr("table_end_0x990"): ["x"]},
                  {SubStr("table_begin_0x988"): shared,
                   "table_end_0x990": ["x"]}):
        try:
            table_entry(owner, 0)
            check("str-subclass slot key refused", False)
        except KeyError:
            check("str-subclass slot key refused", True)
    check("exact slots still select", table_entry(good, 0) == "e0")

    # The owner holds exactly the two documented slots, and
    # both slots are lists or None: the same non-list object in
    # both slots must not spell an empty table, a distinct
    # non-list end must not spell a non-empty one, and a
    # foreign owner key must not hide beside the slots.
    same_text = "abc"
    for owner, name in (
            ({"table_begin_0x988": same_text,
              "table_end_0x990": same_text},
             "same str slots refused"),
            ({"table_begin_0x988": 0, "table_end_0x990": 0},
             "same int slots refused"),
            ({"table_begin_0x988": False, "table_end_0x990": False},
             "same bool slots refused"),
            ({"table_begin_0x988": shared, "table_end_0x990": 123},
             "non-list end refused"),
            ({"table_begin_0x988": shared, "table_end_0x990": "x"},
             "str end refused"),
            (dict(good, foreign=1), "foreign owner key refused")):
        try:
            table_entry(owner, 0)
            check(name, False)
        except ValueError:
            check(name, True)
    check("exact slots still load after slot guards",
          table_entry(good, 2) == "e2")
    check("empty exact slots still return null",
          table_entry({"table_begin_0x988": shared,
                       "table_end_0x990": shared}, 0) is None)

    print("%d checks pass" % len(CHECKS))


if __name__ == "__main__":
    main()
