"""Tests for tools/downward_group_scan_115.py (node #115, RE-001).

Run with pytest when available, or directly: python3 this file.
"""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from downward_group_scan_115 import (
    downward_scan,
    group_sum,
    index_leaf,
    leaf_sum,
)


def group(*sizes):
    return {"pointers": [{"size_field": s} for s in sizes]}


def test_small_counts_return_n():
    groups = [group(1), group(2)]
    for n in (1, 0, -3):
        assert downward_scan(n, groups, [0, 0]) == n


def test_first_nonempty_from_top_returns_i_plus_one():
    # The scan returns at the first non-empty group met from the top:
    # a positive count falls through to the epilogue returning i + 1.
    groups = [group(1), group(2), group(3)]
    assert downward_scan(3, groups, [0, 0, 0, 0]) == 3
    groups4 = [group(1), group(2), group(3), group(4)]
    assert downward_scan(4, groups4, [0, 0, 0, 0, 0]) == 4

def test_empty_top_group_below_index_returns_i_plus_one():
    # n = 3: group 2 empty, index_array[2] = 4, group 3's leading sum 5.
    # cmp %rax,%r15; jb: 4 < 5 unsigned, so return i + 1 = 3.
    groups = [group(1), group(2), {"pointers": []}, group(5)]
    assert downward_scan(3, groups, [0, 0, 4, 0]) == 3

def test_empty_top_group_at_or_above_index_continues_down():
    # group 2 empty, index_array[2] = 10, group 3's sum 5: 10 < 5 is
    # false, so the scan steps to group 1 (non-empty) and returns 2.
    groups = [group(1), group(2), {"pointers": []}, group(5)]
    assert downward_scan(3, groups, [0, 0, 10, 0]) == 2

def test_nonempty_group_above_empty_group_wins_first():
    # n = 4: group 3 is non-empty, so the scan returns 4 at once; the
    # empty group 2 below it is never reached.
    groups = [group(1), group(2), {"pointers": []}, group(9), group(3)]
    assert downward_scan(4, groups, [0, 0, 7, 0, 0]) == 4

def test_comparison_uses_group_n_not_group_i():
    # n = 4, group 3 empty, a = index_array[3] = 2, group 4's sum = 3:
    # 2 < 3, so return i + 1 = 4. A model that wrongly used group i's
    # own (empty) sum of 0 would give 2 < 0 false and continue to 3.
    groups = [group(1), group(2), group(3), {"pointers": []}, group(3)]
    assert downward_scan(4, groups, [0, 0, 0, 2, 0]) == 4
    # a = 5, group 4's sum = 3: 5 < 3 is false, so step to group 2
    # (non-empty) and return 3.
    assert downward_scan(4, groups, [0, 0, 0, 5, 0]) == 3

def test_single_null_pointer_counts_as_nonempty():
    # Range length is 1, so the count test passes and the scan returns
    # i + 1 at once, even though the leaf sum over that group would
    # be 0; the callee branch is never taken for this group.
    groups = [group(1), group(2), {"pointers": [None]}]
    assert downward_scan(3, groups, [0, 0, 0]) == 3

def test_leaf_sum_stops_at_first_null():
    assert leaf_sum({"pointers": [{"size_field": 4}, None,
                                    {"size_field": 100}]}) == 4
    assert leaf_sum({"pointers": [None, {"size_field": 100}]}) == 0
    assert leaf_sum({"pointers": []}) == 0


def test_unsigned_comparison():
    # Wrapped sum 2**64 - 1 is huge unsigned, so 5 < huge holds.
    big = {"pointers": [{"size_field": -1}]}
    groups = [group(1), {"pointers": []}, big]
    assert group_sum(groups, 2) == -1
    # n = 2: group 1 empty, a = index_array[1] = 5, b = 2**64 - 1:
    # 5 < b, so return i + 1 = 2.
    assert downward_scan(2, groups, [0, 5, 0]) == 2

def test_wrapped_leaf_sum():
    total = leaf_sum({"pointers": [{"size_field": (1 << 63)},
                                    {"size_field": (1 << 63)}]})
    assert total == 0  # 2**64 wraps to 0 in the signed 64-bit view


def test_index_leaf_sign_extends():
    assert index_leaf([10, 20, 30], 1) == 20
    # i is sign-extended before the load, so -1 reads before the array:
    # the entry is missing, not the last element.
    assert index_leaf([10, 20, 30], (1 << 32) + 1) == 20


def test_negative_entries_raise():
    # Python's negative indexing must not invent the entry the binary
    # reads before the array; the model promises IndexError there.
    for call in (lambda: index_leaf([10, 20, 30], -1),
                 lambda: group_sum([group(1)], -1)):
        try:
            call()
        except IndexError:
            pass
        else:
            raise AssertionError("expected IndexError for a negative entry")
    try:
        index_leaf([10, 20, 30], True)
    except ValueError:
        pass
    else:
        raise AssertionError("bool index accepted")


def test_missing_group_raises():
    try:
        downward_scan(3, [group(1)], [0, 0, 0, 0])
    except IndexError:
        pass
    else:
        raise AssertionError("expected IndexError for a missing group")


def test_missing_field_guards():
    try:
        leaf_sum({})
    except KeyError:
        pass
    else:
        raise AssertionError("expected KeyError for a missing pointers field")


def test_packet_checks():
    packet = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-downward-group-scan-115"
    assert (packet / "records.json").exists()
    assert (packet / "MANIFEST.sha256").exists()
    for name in ("scanner_0x5d52bb0.objdump", "stub_0x60d5390.objdump",
                 "index_leaf_0x5f6c740.objdump", "group_sum_0x5f6c300.objdump",
                 "leaf_0x5da4de0.objdump"):
        assert (packet / name).exists()


def test_native_width_exactness():
    # The ecx count is a signed dword: bool/float spellings refuse,
    # wide values wrap (2**32 + 2 scans as count 2).
    for bad in (True, 2.0):
        try:
            downward_scan(bad, [], [])
        except ValueError:
            pass
        else:
            raise AssertionError("count spelling accepted: %r" % (bad,))
    groups = [{"pointers": []}, {"pointers": []},
              {"pointers": [{"size_field": 5}]}]
    assert downward_scan((1 << 32) + 2, groups, [0, 0]) == 2
    # size_field is the +0x10 qword; fields after the null stop are
    # never read, so a malformed spelling there stays unread.
    assert leaf_sum({"pointers": [{"size_field": (1 << 64) + 7},
                                  None, {"size_field": True}]}) == 7
    try:
        leaf_sum({"pointers": [{"size_field": 1.0}]})
    except ValueError:
        pass
    else:
        raise AssertionError("float size_field accepted")
    # The index-array value is a qword read only on the empty-group
    # arm; a bool spelling there refuses instead of aliasing 1.
    try:
        downward_scan(2, groups, [0, True])
    except ValueError:
        pass
    else:
        raise AssertionError("bool index value accepted")


def test_inexact_containers_refuse():
    # Groups, pointer ranges, elements, and the index array are
    # modelled arrays/entries: dict/list subclasses spell their
    # contents, tuples/dicts alias them, non-mappings fault raw.
    class LyingDict(dict):
        def __getitem__(self, k):
            return {"pointers": [{"size_field": 999}]}[k]

    class LyingList(list):
        def __iter__(self):
            return iter([{"size_field": 999}])

        def __len__(self):
            return 1

    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError for inexact container")

    groups = [{"pointers": []}, {"pointers": [{"size_field": 5}]},
              {"pointers": []}, {"pointers": [{"size_field": 1}]}]
    refuses(lambda: downward_scan(3, [groups[0], groups[1],
                                      LyingDict(), groups[3]], [0] * 4))
    refuses(lambda: downward_scan(3, [groups[0], groups[1],
                                      {"pointers": LyingList()},
                                      groups[3]], [0] * 4))
    refuses(lambda: downward_scan(3, tuple(groups), [0] * 4))
    refuses(lambda: downward_scan(3, groups, {0: 0, 1: 0, 2: 0, 3: 0}))
    refuses(lambda: leaf_sum({"pointers": "ab"}))
    refuses(lambda: leaf_sum({"pointers": [[5]]}))
    assert downward_scan(3, groups, [10, 10, 10, 10]) == 2
    # n <= 1 returns before any group is read.
    assert downward_scan(1, None, None) == 1



def test_exact_documented_key_sets():
    # Extra keys beside the documented group/element shapes refuse;
    # elements after the null stop stay unread.
    for bad in (lambda: leaf_sum({"pointers": [], "extra": 1}),
                lambda: leaf_sum(
                    {"pointers": [{"size_field": 5, "extra": 1}]}),
                lambda: downward_scan(
                    3, [group(1), group(1),
                        {"pointers": [1], "extra": 1}, group(1)],
                    [0, 0, 0, 0])):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("extra key accepted")
    assert leaf_sum({"pointers": [None, {"extra": 1}]}) == 0




def test_pinned_constants_refused_0815():
    # _MASK64 rebound to a 32-bit mask summed size fields and compared
    # index values at 32 bits, flipping the arm that picks the returned
    # index; the routine address constants rebound left the model naming
    # routines it does not implement; any name deleted crashed raw or
    # passed silently. The names could be rebound or deleted unchecked.
    import downward_group_scan_115 as mod
    names = ('SCANNER', 'STUB', 'INDEX_LEAF', 'GROUP_SUM', 'LEAF',
             '_MASK64')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.downward_scan(1, [], [])
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod._MASK64 = 0xffffffff
        try:
            refused()
        finally:
            mod._MASK64 = saved['_MASK64']
        del mod.SCANNER
        try:
            refused()
        finally:
            mod.SCANNER = saved['SCANNER']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.SCANNER == 0x5d52bb0
    assert mod.LEAF == 0x5da4de0
    assert mod._MASK64 == 0xffffffffffffffff
    assert mod.downward_scan(1, [], []) == 1


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        test()
    print(f"{len(tests)} tests passed")
