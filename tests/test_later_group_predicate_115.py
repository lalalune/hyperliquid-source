"""Tests for tools/later_group_predicate_115.py (node #115 predicate 0x5f6d600).

Run with pytest when available, or directly: python3 this file.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from later_group_predicate_115 import LaterGroupPredicate


def pred(count, entries, group, elem_index=0, selector=None):
    return LaterGroupPredicate(count, entries, group, elem_index,
                               selector or (lambda g: 0))


def test_group0_non_last_returns_one():
    # Entry 0 spans 3 eight-byte elements: last index 2.
    assert pred(3, [(0x1000, 0x1018), (0, 0), (0, 0)], 0, 0).run() == 1
    assert pred(3, [(0x1000, 0x1018), (0, 0), (0, 0)], 0, 1).run() == 1


def test_group0_last_count_one_returns_zero():
    assert pred(1, [(0x1000, 0x1018)], 0, 2).run() == 0


def test_group0_last_all_later_empty_returns_zero():
    entries = [(0x1000, 0x1018), (0x2000, 0x2000), (0x3000, 0x3000)]
    assert pred(3, entries, 0, 2).run() == 0


def test_group0_last_later_nonempty_returns_one():
    entries = [(0x1000, 0x1018), (0x2000, 0x2000), (0x3000, 0x3010)]
    assert pred(3, entries, 0, 2).run() == 1


def test_group0_unspellable_entry0_span_refused():
    # Entry 0's byte length is divided by 8 for the last index: a
    # whole-element range spells only a non-negative multiple of
    # 8. Reversed spans and lengths with a remainder floor/wrap
    # to a last index no real range has, so they refuse instead
    # of deciding (each elem_index below is the floored/wrapped
    # "last" the unguarded computation would have matched).
    bad = [(0x1000, 0x100C, 0), (0x1000, 0x1004, 0xFFFFFFFF),
           (0x1000, 0x1019, 2), (0x1000, 0x1011, 1),
           (0x1018, 0x1000, 0xFFFFFFFC), (0x1008, 0x1000, 0),
           (0, (1 << 64) - 8, 0)]
    for begin, end, ei in bad:
        try:
            pred(2, [(begin, end), (0, 0)], 0, ei).run()
        except ValueError:
            pass
        else:
            raise AssertionError(
                "expected ValueError for span (%#x, %#x)" % (begin, end))
    # Spellable spans keep their answers, including the empty
    # range and the pinned 32-bit wrap.
    assert pred(2, [(0x1000, 0x1018), (0, 0)], 0, 2).run() == 0
    assert pred(2, [(0x1000, 0x1008), (0, 0)], 0, 0).run() == 0
    assert pred(2, [(0, 0), (0, 0)], 0, 0).run() == 1
    assert pred(2, [(0, 1 << 35), (0, 0)], 0, 0xFFFFFFFF).run() == 0
    # A reversed later entry still spells nonempty on the
    # equality-only arms.
    assert pred(2, [(0x1000, 0x1018), (0x2010, 0x2000)], 0, 2).run() == 1


def test_group0_last_begin_past_end_is_nonempty():
    # Equality is the test: begin != end counts, even past-end.
    entries = [(0x1000, 0x1018), (0x2010, 0x2000)]
    assert pred(2, entries, 0, 2).run() == 1


def test_group0_last_32bit_wrap():
    # (end - begin) >> 3 == 2**32: low 32 bits are 0, so last == 0xffffffff.
    entries = [(0, 1 << 35), (0, 0)]
    assert pred(2, entries, 0, 0xFFFFFFFF).run() == 0
    assert pred(2, entries, 0, 0).run() == 1


def test_later_entry_begin_end_are_read_at_qword_width():
    # Begin/end are stored qwords: (0, 2**64) and (2**64, 0) are the
    # empty pattern begin == end, so neither arm may treat the later
    # group as nonempty or consult the selector for it.
    entries = [(0x1000, 0x1018), (0, 1 << 64)]
    assert pred(2, entries, 0, 2).run() == 0
    calls = []
    entries = [(0, 0), (0, 0), (1 << 64, 0)]
    p = pred(3, entries, 1, 0, lambda g: calls.append(g) or 1)
    assert p.run() == 0
    assert calls == []


def test_nonzero_group_no_later_groups_returns_zero():
    calls = []
    p = pred(3, [(0, 0)] * 3, 2, 0,
             lambda g: calls.append(g) or 1)
    assert p.run() == 0
    assert calls == []


def test_nonzero_group_empty_later_skipped():
    calls = []
    entries = [(0, 0), (0, 0), (0x2000, 0x2000), (0x3000, 0x3010)]
    p = pred(4, entries, 1, 0, lambda g: calls.append(g) or 0)
    assert p.run() == 0
    assert calls == [3]


def test_nonzero_group_selector_hit_returns_one_at_first_hit():
    calls = []
    entries = [(0, 0), (0, 0), (0x2000, 0x2010), (0x3000, 0x3010)]

    def sel(g):
        calls.append(g)
        return 1 if g == 3 else 0

    p = pred(4, entries, 1, 0, sel)
    assert p.run() == 1
    assert calls == [2, 3]


def test_nonzero_group_selector_hit_stops_scan():
    calls = []
    entries = [(0, 0), (0, 0), (0x2000, 0x2010), (0x3000, 0x3010)]

    def sel(g):
        calls.append(g)
        return 1

    assert pred(4, entries, 1, 0, sel).run() == 1
    assert calls == [2]


def test_nonzero_group_r8_ignored():
    entries = [(0, 0), (0, 0), (0x2000, 0x2000)]
    assert pred(3, entries, 1, 999).run() == 0
    assert pred(3, entries, 2, 999).run() == 0


def test_nonzero_group_unread_elem_index_not_masked():
    # r8d is read only when group == 0: outside that arm a
    # non-integer elem_index is never touched, so it cannot crash
    # the model. On the group-0 arm it is still read at dword width.
    entries = [(0, 0), (0, 0), (0x2000, 0x2000)]
    assert pred(3, entries, 1, None).run() == 0
    assert pred(3, entries, 2, "not-an-index").run() == 0
    entries = [(0x1000, 0x1018), (0, 0), (0, 0)]
    assert pred(3, entries, 0, (1 << 32) + 2).run() == 0


def test_guards():
    for bad in (pred(3, [(0x1000, 0x1008)], 0, 0),
                pred(3, [(0x1000, 0x1008), (0, 0)], 0, 0)):
        # group-0 last arm scanning past a too-short entry list
        try:
            bad.run()
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError")
    try:
        LaterGroupPredicate(3, [(0, 0)], -1, 0, lambda g: 0)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for negative group")


def test_group_is_masked_to_ecx_width():
    # ecx is 32-bit: group 2**32 is group 0, so the group-0 arm decides.
    entries = [(0x1000, 0x1018), (0, 0), (0, 0)]
    assert pred(3, entries, 1 << 32, 0).run() == 1
    assert pred(3, entries, 1 << 32, 2).run() == 0


def test_fields_are_exact_integers():
    # Stored fields are exact integers: bool must not alias 1/0 and
    # float/str/None must refuse with ValueError, not TypeError.
    entries = [(0x1000, 0x1018), (0, 0), (0, 0)]
    for bad_count in (True, 3.0, "3", None):
        try:
            pred(bad_count, entries, 0, 2)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for count %r"
                                 % (bad_count,))
    for bad_group in (True, False):
        try:
            pred(3, entries, bad_group, 2)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for group %r"
                                 % (bad_group,))
    for bad_entry in ((True, 0x1018), (0x1000, 24.0), ("0", 0)):
        try:
            pred(3, [bad_entry, (0, 0), (0, 0)], 0, 2).run()
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for entry %r"
                                 % (bad_entry,))
    for bad_elem in (True, 2.0, "2", None):
        try:
            pred(3, entries, 0, bad_elem).run()
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for elem %r"
                                 % (bad_elem,))


def test_unread_fields_stay_unread():
    # Exactness checks follow the native reads: a malformed later
    # entry is untouched when group 0 is not last, entries at or
    # before group are untouched on the nonzero arm, and elem_index
    # stays unread outside group 0 even when it is a bool.
    entries = [(0x1000, 0x1018), (True, "bad"), (None, 1.5)]
    assert pred(3, entries, 0, 0).run() == 1
    entries = [(True, "bad"), (None, 1.5), (0x2000, 0x2000)]
    assert pred(3, entries, 1, True).run() == 0


def test_packet_records_match_model_windows():
    here = os.path.dirname(os.path.abspath(__file__))
    rec = json.load(open(os.path.join(
        here, "..", "research", "work-items",
        "RE-001-later-group-predicate-115", "records.json")))
    assert rec["windows"]["predicate"]["start"] == "0x5f6d600"
    assert rec["windows"]["predicate"]["stop"] == "0x5f6d6f4"
    assert rec["windows"]["selector"]["start"] == "0x5f6c2a0"
    assert rec["census"]["predicate"]["direct_calls"] == [
        "0x5da51be", "0x5f6d7e1"]
    assert rec["census"]["selector"]["direct_calls"] == [
        "0x5df1739", "0x5df186a", "0x5ebd196", "0x5f6d67e"]


def test_entry_and_selector_shapes_refused():
    # A two-byte bytes entry would unpack to begin=0, end=8
    # (nonempty) and a two-key dict to its keys; both refuse.
    # The bad entry must be one the predicate actually reads:
    # group 0 at its last element (index 2 of 3) scans entry 1.
    # (Group 1 with count 2 scans no later entry, so a bad entry
    # 1 there is unread and the model rightly leaves it alone.)
    assert pred(2, [(0x1000, 0x1018), (0, 8)], 0, 2).run() == 1
    assert pred(2, [(0x1000, 0x1018), (8, 8)], 0, 2).run() == 0
    for bad in (b"\x00\x08", {0: 1, 8: 2}, [0, 8], (0,)):
        try:
            pred(2, [(0x1000, 0x1018), bad], 0, 2).run()
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for entry %r" % (bad,))
    # The entries container itself: dict/bytes/str do not alias it.
    for bad in ({0: (0, 0)}, b"ab", "ab"):
        try:
            pred(1, bad, 0, 0)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for entries %r" % (bad,))
    # Selector contract is exactly 0/1. The selector is consulted
    # only for a nonempty group after the element's own group, so
    # group 1 needs a nonempty entry 2 (count 3) to reach it.
    entries = [(0x1000, 0x1018), (0, 0), (0x2000, 0x2008)]
    for bad in ("yes", 2, [], None, True):
        try:
            pred(3, entries, 1, 0, selector=lambda g, v=bad: v).run()
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for selector %r" % (bad,))
    assert pred(3, entries, 1, 0, selector=lambda g: 1).run() == 1
    assert pred(3, entries, 1, 0, selector=lambda g: 0).run() == 0



def test_rewritten_fields_are_re_read_exactly():
    # Fields rewritten after construction are re-read exactly
    # at run time: a float count otherwise decides by
    # comparison (or crashes range()), a bool group aliases
    # group 1, and a dict entries array aliases by key.
    entries = [(0, 0), (0, 0), (0x2000, 0x2010)]
    p = pred(3, entries, 1, 0, lambda g: 1)
    p.count = 3.0
    try:
        p.run()
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for mutated count")
    p = pred(3, [(0x1000, 0x1018), (0, 0), (0x2000, 0x2010)], 0, 2)
    p.count = 3.0
    try:
        p.run()
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for mutated count")
    p = pred(3, entries, 1, 0, lambda g: 1)
    p.group = True
    try:
        p.run()
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for mutated group")
    p = pred(3, entries, 1, 0, lambda g: 1)
    p.entries = {0: (0, 0), 1: (0, 0), 2: (0x2000, 0x2010)}
    try:
        p.run()
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for mutated entries")
    # A wide exact group still reads at ecx width after a
    # rewrite, exactly as at construction.
    p = pred(3, [(0x1000, 0x1018), (0, 0), (0, 0)], 1, 0)
    p.group = 1 << 32
    assert p.run() == 1


def test_spelling_subclass_is_not_the_modelled_predicate():
    # A subclass overriding _entry spells every group nonempty
    # regardless of the entry array it was built with.
    class SpellingPredicate(LaterGroupPredicate):
        def _entry(self, index):
            return (0x2000, 0x2010)

    entries = [(0, 0), (0, 0), (0x2000, 0x2000)]
    assert pred(3, entries, 1, 0, lambda g: 1).run() == 0
    try:
        SpellingPredicate(3, entries, 1, 0, lambda g: 1).run()
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for spelling subclass")

def test_deleted_fields_refuse_cleanly():
    # A field deleted after construction is a malformed spelling
    # like a rewritten one: ValueError, not a raw AttributeError.
    # Fields the arm never reads stay unread even when deleted.
    cases = []
    p = pred(3, [(0, 0), (0, 0), (0x2000, 0x2010)], 1, 0, lambda g: 1)
    del p.count
    cases.append(p)
    p = pred(3, [(0, 0), (0, 0), (0x2000, 0x2010)], 1, 0, lambda g: 1)
    del p.group
    cases.append(p)
    p = pred(3, [(0, 0), (0, 0), (0x2000, 0x2010)], 1, 0, lambda g: 1)
    del p.entries
    cases.append(p)
    p = pred(3, [(0x1000, 0x1018), (0, 0), (0, 0)], 0, 2)
    del p.elem_index
    cases.append(p)
    p = pred(3, [(0, 0), (0, 0), (0x2000, 0x2010)], 1, 0, lambda g: 1)
    del p.selector
    cases.append(p)
    for p in cases:
        try:
            p.run()
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for deleted field")
    # Unread deleted fields: elem_index off the group-0 arm and
    # selector with no nonempty later group are never touched.
    p = pred(3, [(0, 0), (0, 0), (0x2000, 0x2000)], 1, 0, lambda g: 1)
    del p.elem_index
    del p.selector
    assert p.run() == 0


def test_lying_metaclass_entries_refused():
    # `type(entries) in (list, tuple)` compares with ==, so a
    # foreign iterable whose metaclass __eq__ answers True was
    # admitted as the entry array in the ctor and on re-read.
    class Meta(type):
        def __eq__(cls, other):
            return True
        __hash__ = type.__hash__

    class Evil(metaclass=Meta):
        def __init__(self, items):
            self.items = items
        def __iter__(self):
            return iter(self.items)
        def __len__(self):
            return len(self.items)
        def __getitem__(self, index):
            return self.items[index]

    entries = [(0, 8), (0, 8)]
    try:
        pred(2, Evil(entries), 0, 0, lambda g: 1)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for evil entries")
    p = pred(2, entries, 0, 0, lambda g: 1)
    p.entries = Evil(entries)
    try:
        p.run()
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for rewritten evil")
    assert pred(2, entries, 0, 0, lambda g: 1).run() == 1
    assert pred(2, tuple(entries), 0, 0, lambda g: 1).run() == 1

TESTS = [v for k, v in sorted(globals().items())
         if k.startswith("test_")]

if __name__ == "__main__":
    for fn in TESTS:
        fn()
    print("%d model checks pass" % len(TESTS))
