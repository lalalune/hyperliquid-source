#!/usr/bin/env python3
"""Tests for tools/slot_lookup_append_115.py (node #115 RE-001 windows
0x5f45cf0, 0x5f6b620, 0x5f78060).

Run under plain python3 (pytest is not installed on this VM):
  python3 tests/test_slot_lookup_append_115.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from slot_lookup_append_115 import (
    SlotLookupError,
    make_accumulator,
    make_element,
    make_group,
    make_slot,
    slot_lookup,
)


def run_case(slot, element=None, groups=None, index=0, acc=None):
    element = element if element is not None else make_element()
    acc = acc if acc is not None else make_accumulator(groups or [make_group()])
    return slot_lookup([slot], acc, element, index), acc, element


class TestStage1(unittest.TestCase):
    def test_hit_flag_set_updates_totals(self):
        slot = make_slot(mode1=0, chain1=[7, 9])
        element = make_element(key=9, lo=30, hi=100, ref=5, flag=1)
        acc = make_accumulator([make_group()])
        acc["fb0"], acc["fb8"], acc["fc0"] = 1000, 500, 10
        outcome, acc, element = run_case(slot, element, acc=acc)
        self.assertEqual(outcome, "leaf")
        self.assertEqual(acc["fb0"], 1000 + 100 - 30)
        self.assertEqual(acc["fb8"], 500 - 100)
        self.assertEqual(acc["fc0"], 9)
        self.assertEqual(element["ref"], 5)  # leaf never touches +0xb0

    def test_hit_flag_clear_is_noop(self):
        slot = make_slot(mode1=0, chain1=[9])
        element = make_element(key=9, lo=30, hi=100, flag=0)
        acc = make_accumulator([make_group()])
        acc["fb0"], acc["fb8"], acc["fc0"] = 1000, 500, 10
        outcome, acc, _ = run_case(slot, element, acc=acc)
        self.assertEqual(outcome, "leaf")
        self.assertEqual((acc["fb0"], acc["fb8"], acc["fc0"]),
                         (1000, 500, 10))

    def test_miss_falls_through_to_append(self):
        slot = make_slot(mode1=0, chain1=[7], mode2=0, list2=[])
        element = make_element(key=9, ref=0, flag=1)
        group = make_group(cap=2)
        outcome, acc, element = run_case(
            slot, element, groups=[group])
        self.assertEqual(outcome, "append")
        self.assertEqual(group["items"], [element])
        self.assertEqual(element["ref"], 1)

    def test_leaf_wraps(self):
        slot = make_slot(mode1=0, chain1=[3])
        element = make_element(key=3, lo=50, hi=20, flag=1)
        acc = make_accumulator([make_group()])
        acc["fb0"], acc["fb8"] = 10, 5
        _, acc, _ = run_case(slot, element, acc=acc)
        self.assertEqual(acc["fb0"], (10 + 20 - 50) % (1 << 64))
        self.assertEqual(acc["fb8"], (5 - 20) % (1 << 64))


class TestStage2(unittest.TestCase):
    def test_first_record_hit(self):
        slot = make_slot(mode1=1, count1=4, table1={1: [9, 5]})
        element = make_element(key=9, lo=0, hi=7, flag=1)
        acc = make_accumulator([make_group()])
        outcome, _, _ = run_case(slot, element, acc=acc)
        self.assertEqual(outcome, "leaf")

    def test_chain_hit_bucket_consistent(self):
        # key 9, count 4 -> bucket 1; chain [5, 9]: 5 % 4 == 1 ok.
        slot = make_slot(mode1=1, count1=4, table1={1: [5, 9]})
        element = make_element(key=9, lo=0, hi=7, flag=1)
        acc = make_accumulator([make_group()])
        outcome, _, _ = run_case(slot, element, acc=acc)
        self.assertEqual(outcome, "leaf")

    def test_chain_bucket_mismatch_falls_through_to_append(self):
        # key 9, count 4 -> bucket 1; chain [5, 6]: 6 % 4 == 2 != 1,
        # so the walk abandons stage 2 and the empty list appends.
        slot = make_slot(mode1=1, count1=4, table1={1: [5, 6]},
                         mode2=0, list2=[])
        element = make_element(key=9, ref=0, flag=1)
        group = make_group(cap=2)
        outcome, _, element = run_case(slot, element, groups=[group])
        self.assertEqual(outcome, "append")
        self.assertEqual(group["items"], [element])

    def test_null_bucket_falls_through_to_stage3_leaf(self):
        element = make_element(key=9, lo=0, hi=7, flag=1)
        other = make_element(key=9)
        slot = make_slot(mode1=1, count1=4, table1={},
                         mode2=1, count2=4,
                         table2={1: [{"key": 9, "owner": other}]})
        acc = make_accumulator([make_group()])
        outcome, _, _ = run_case(slot, element, acc=acc)
        self.assertEqual(outcome, "leaf")


class TestStage3AndList(unittest.TestCase):
    def test_stage3_owner_differs_is_leaf(self):
        element = make_element(key=9, lo=0, hi=7, flag=1)
        other = make_element(key=9)
        slot = make_slot(mode1=0, chain1=[], mode2=1, count2=4,
                         table2={1: [{"key": 9, "owner": other}]})
        acc = make_accumulator([make_group()])
        outcome, _, _ = run_case(slot, element, acc=acc)
        self.assertEqual(outcome, "leaf")

    def test_stage3_owner_same_is_append(self):
        element = make_element(key=9, ref=2, flag=1)
        slot = make_slot(mode1=0, chain1=[], mode2=1, count2=4,
                         table2={1: [{"key": 9, "owner": element}]})
        group = make_group(cap=2)
        outcome, _, element = run_case(slot, element, groups=[group])
        self.assertEqual(outcome, "append")
        self.assertEqual(group["items"], [element])
        self.assertEqual(element["ref"], 3)

    def test_stage3_miss_is_append(self):
        element = make_element(key=9, ref=0, flag=1)
        slot = make_slot(mode1=0, chain1=[], mode2=1, count2=4,
                         table2={1: [{"key": 5, "owner": element}]})
        group = make_group(cap=2)
        outcome, _, _ = run_case(slot, element, groups=[group])
        self.assertEqual(outcome, "append")

    def test_list_owner_differs_is_leaf(self):
        element = make_element(key=9, lo=0, hi=7, flag=1)
        other = make_element(key=9)
        slot = make_slot(mode1=0, chain1=[], mode2=0,
                         list2=[{"key": 9, "owner": other}])
        acc = make_accumulator([make_group()])
        outcome, _, _ = run_case(slot, element, acc=acc)
        self.assertEqual(outcome, "leaf")

    def test_append_grow_path(self):
        element = make_element(key=9, ref=4, flag=1)
        group = make_group(items=[make_element()], cap=1)
        slot = make_slot(mode1=0, chain1=[], mode2=0, list2=[])
        outcome, _, element = run_case(slot, element, groups=[group])
        self.assertEqual(outcome, "append")
        self.assertEqual(group["items"][-1], element)
        self.assertEqual(element["ref"], 5)
        self.assertGreaterEqual(group["cap"], len(group["items"]))


class TestMaskAndGuards(unittest.TestCase):
    def test_key_mask_applied(self):
        # Raw key 0x4000000000000009 masks to 9, matching the chain.
        slot = make_slot(mode1=0, chain1=[9])
        element = make_element(key=0x4000000000000009, lo=0, hi=1, flag=1)
        acc = make_accumulator([make_group()])
        outcome, _, _ = run_case(slot, element, acc=acc)
        self.assertEqual(outcome, "leaf")

    def test_mode_count_flag_read_at_native_width(self):
        # mode/count fields are qwords, the element flag a byte:
        # 2**64 mode reads as 0 (chain arm) and flag 256 as byte 0,
        # so the leaf is a no-op.
        slot = make_slot(mode1=1 << 64, chain1=[9])
        element = make_element(key=9, lo=30, hi=100, flag=1)
        element["flag"] = 256
        acc = make_accumulator([make_group()])
        outcome, acc, _ = run_case(slot, element, acc=acc)
        self.assertEqual(outcome, "leaf")
        self.assertEqual((acc["fb0"], acc["fb8"], acc["fc0"]), (0, 0, 0))
        # count1 2**64 + 4 buckets like count 4; a stage-3 record
        # key 2**64 + 9 reads as 9.
        slot = make_slot(mode1=1, count1=(1 << 64) + 4, table1={1: [9]})
        element = make_element(key=9, lo=0, hi=7, flag=1)
        outcome, _, _ = run_case(slot, element)
        self.assertEqual(outcome, "leaf")
        other = make_element(key=9)
        slot = make_slot(mode1=0, chain1=[], mode2=0,
                         list2=[{"key": (1 << 64) + 9, "owner": other}])
        element = make_element(key=9, lo=0, hi=7, flag=1)
        outcome, _, _ = run_case(slot, element)
        self.assertEqual(outcome, "leaf")

    def test_bool_float_operands_refused(self):
        # Bool/float qword and flag operands raise SlotLookupError
        # instead of aliasing through the masks.
        with self.assertRaises(SlotLookupError):
            make_element(flag=True)
        with self.assertRaises(SlotLookupError):
            make_slot(mode1=1.0)
        slot = make_slot(mode1=0, chain1=[9])
        element = make_element(key=9, flag=1)
        element["flag"] = "1"
        with self.assertRaises(SlotLookupError):
            run_case(slot, element)

    def test_zero_count_traps(self):
        slot = make_slot(mode1=1, count1=0, table1={})
        with self.assertRaises(SlotLookupError):
            run_case(slot)
        slot = make_slot(mode1=0, chain1=[], mode2=1, count2=0,
                         table2={})
        with self.assertRaises(SlotLookupError):
            run_case(slot)

    def test_bad_index_guards(self):
        slot = make_slot(mode1=0, chain1=[9])
        element = make_element(key=9)
        acc = make_accumulator([make_group()])
        with self.assertRaises(SlotLookupError):
            slot_lookup([slot], acc, element, -1)
        with self.assertRaises(SlotLookupError):
            slot_lookup([slot], acc, element, 1)


class TestLazyAndExactFields(unittest.TestCase):
    def test_append_leaves_unread_fields_unread(self):
        slot = make_slot(mode1=0, chain1=[], mode2=0, list2=[])
        element = {"key": 9, "ref": 0}
        group = make_group(cap=2)
        acc = {"groups": [group]}
        outcome = slot_lookup([slot], acc, element, 0)
        self.assertEqual(outcome, "append")
        self.assertEqual(group["items"], [element])
        self.assertEqual(element["ref"], 1)

    def test_leaf_flag_clear_leaves_unread_fields_unread(self):
        slot = make_slot(mode1=0, chain1=[9])
        element = {"key": 9, "flag": 0}
        outcome = slot_lookup([slot], {}, element, 0)
        self.assertEqual(outcome, "leaf")

    def test_leaf_fields_read_exactly_without_partial_mutation(self):
        slot = make_slot(mode1=0, chain1=[9])
        element = make_element(key=9, lo=30, hi=(1 << 64) + 100, flag=1)
        acc = make_accumulator([make_group()])
        acc["fb0"], acc["fb8"], acc["fc0"] = 1000, 500, 10
        outcome, acc, _ = run_case(slot, element, acc=acc)
        self.assertEqual(outcome, "leaf")
        self.assertEqual((acc["fb0"], acc["fb8"], acc["fc0"]),
                         (1070, 400, 9))
        element = make_element(key=9, lo=30, hi=100, flag=1)
        element["hi"] = True
        acc = make_accumulator([make_group()])
        acc["fb0"], acc["fb8"], acc["fc0"] = 1000, 500, 10
        with self.assertRaises(SlotLookupError):
            run_case(slot, element, acc=acc)
        self.assertEqual((acc["fb0"], acc["fb8"], acc["fc0"]),
                         (1000, 500, 10))

    def test_bool_key_index_ref_and_cap_refused(self):
        slot = make_slot(mode1=0, chain1=[1])
        element = make_element(key=1, flag=0)
        element["key"] = True
        with self.assertRaises(SlotLookupError):
            run_case(slot, element)
        slot = make_slot(mode1=0, chain1=[], mode2=0, list2=[])
        element = make_element(key=9, ref=0)
        acc = make_accumulator([make_group(cap=2), make_group(cap=2)])
        with self.assertRaises(SlotLookupError):
            slot_lookup([slot, slot], acc, element, True)
        element = make_element(key=9, ref=0)
        element["ref"] = True
        group = make_group(cap=2)
        with self.assertRaises(SlotLookupError):
            run_case(slot, element, groups=[group])
        self.assertEqual(group["items"], [])
        element = make_element(key=9, ref=0)
        group = {"items": [], "cap": True}
        with self.assertRaises(SlotLookupError):
            run_case(slot, element, groups=[group])
        self.assertEqual(group["items"], [])


class TestInexactShapesRefuse(unittest.TestCase):
    def test_inexact_shapes_refuse(self):
        # Slot/element/accumulator/group/record values are the
        # documented plain dicts and the slot array, chains,
        # tables, record/group/item lists the documented plain
        # lists/dicts: subclasses spell their reads and can
        # swallow stores, dicts alias lists by key, tuples alias
        # the list shape, and list records crash raw. All refuse
        # with SlotLookupError on the arm that reads them.
        class LyingDict(dict):
            def __getitem__(self, key):
                return {"mode1": 0, "chain1": [9]}[key]

        class NoStoreDict(dict):
            def __setitem__(self, key, value):
                pass

        slot = make_slot(mode1=0, chain1=[9])
        element = make_element(key=9, flag=1)
        acc = make_accumulator([make_group(cap=2)])
        cases = [
            lambda: slot_lookup({0: slot}, acc, element, 0),
            lambda: slot_lookup((slot,), acc, element, 0),
            lambda: slot_lookup([LyingDict()], acc, element, 0),
            lambda: slot_lookup([slot], acc, ["key"], 0),
            lambda: slot_lookup([{**make_slot(mode1=0), "chain1": {9: 1}}],
                                acc, element, 0),
            lambda: slot_lookup([{**make_slot(mode1=0), "chain1": (9,)}],
                                acc, element, 0),
            lambda: slot_lookup([{**make_slot(mode1=1, count1=4),
                                  "table1": []}], acc, element, 0),
            lambda: slot_lookup([make_slot(mode1=1, count1=4,
                                           table1={1: (9,)})],
                                acc, element, 0),
            lambda: slot_lookup([{**make_slot(mode1=0, chain1=[], mode2=0),
                                  "list2": ({"key": 9, "owner": object()},)}],
                                acc, element, 0),
            lambda: slot_lookup([make_slot(mode1=0, chain1=[], mode2=0,
                                           list2=[["key"]])],
                                acc, element, 0),
        ]
        for thunk in cases:
            with self.assertRaises(SlotLookupError):
                thunk()
        append_slot = make_slot(mode1=0, chain1=[], mode2=0, list2=[])
        for bad_acc in (
                {"fb0": 0, "fb8": 0, "fc0": 0,
                 "groups": (make_group(cap=2),)},
                {"fb0": 0, "fb8": 0, "fc0": 0,
                 "groups": {0: make_group(cap=2)}},
                make_accumulator([{"items": (), "cap": 2}]),
        ):
            with self.assertRaises(SlotLookupError):
                slot_lookup([append_slot], bad_acc, element, 0)
        nostore = NoStoreDict(make_accumulator([make_group(cap=2)]))
        dict.__setitem__(nostore, "fb0", 1000)
        with self.assertRaises(SlotLookupError):
            slot_lookup([slot], nostore,
                        make_element(key=9, lo=30, hi=100, flag=1), 0)
        self.assertEqual(nostore["fb0"], 1000)
        # Unread arms stay unread: the flag-clear leaf never
        # reads the groups shape, and the append arm never reads
        # the leaf totals.
        outcome = slot_lookup([slot], {"groups": (make_group(),)},
                              make_element(key=9, flag=0), 0)
        self.assertEqual(outcome, "leaf")
        group = make_group(cap=2)
        outcome = slot_lookup([append_slot], {"groups": [group]},
                              {"key": 9, "ref": 0}, 0)
        self.assertEqual(outcome, "append")

    def test_owner_bucket_key_and_negative_cap_refused(self):
        element = make_element(key=9, flag=1)
        other = make_element()
        # A stage-3 record with no owner field is a missing
        # required field, not a different-owner leaf.
        slot = make_slot(mode1=0, chain1=[], mode2=0,
                         list2=[{"key": 9}])
        with self.assertRaises(SlotLookupError):
            slot_lookup([slot], make_accumulator([make_group(cap=2)]),
                        element, 0)
        # Bucket keys are exact integer indices: float/bool
        # spellings aliasing the reached bucket refuse, while
        # an unrelated float key stays unread.
        for table in ({1.0: [9]}, {True: [9]}):
            slot = make_slot(mode1=1, count1=4, table1=table)
            with self.assertRaises(SlotLookupError):
                slot_lookup([slot],
                            make_accumulator([make_group(cap=2)]),
                            element, 0)
        slot = make_slot(mode1=1, count1=4, table1={2.5: [9], 1: [9]})
        outcome = slot_lookup(
            [slot], make_accumulator([make_group(cap=2)]), element, 0)
        self.assertEqual(outcome, "leaf")
        # A negative capacity puts even an empty group's cursor
        # past its capacity end instead of growing it.
        slot = make_slot(mode1=0, chain1=[], mode2=0, list2=[])
        with self.assertRaises(SlotLookupError):
            slot_lookup([slot],
                        make_accumulator([{"items": [], "cap": -5}]),
                        make_element(key=9, ref=0), 0)
        self.assertEqual(other["key"], 0)




import unittest as _unittest_2015
def _pinned_constants_refused_2015():
    # KEY_MASK rebound to the full qword mask turned the masked stage-1
    # hit into an append; SLOT_STRIDE deleted was never read.
    import slot_lookup_append_115 as mod
    names = ('MASK64', 'KEY_MASK', 'SLOT_STRIDE',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.slot_lookup(
        [{'mode1': 0, 'chain1': [9], 'mode2': 0,
          'list2': []}],
        {'fb0': 1000, 'fb8': 500, 'fc0': 10,
         'groups': [{'items': [], 'cap': 1}]},
        {'key': (1 << 63) | 9, 'lo': 30, 'hi': 100,
         'ref': 5, 'flag': 1}, 0)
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
        mod.KEY_MASK = (1 << 64) - 1
        try:
            refused()
        finally:
            mod.KEY_MASK = saved['KEY_MASK']
        del mod.SLOT_STRIDE
        try:
            refused()
        finally:
            mod.SLOT_STRIDE = saved['SLOT_STRIDE']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    acc = {'fb0': 1000, 'fb8': 500, 'fc0': 10,
           'groups': [{'items': [], 'cap': 1}]}
    element = {'key': (1 << 63) | 9, 'lo': 30,
               'hi': 100, 'ref': 5, 'flag': 1}
    outcome = mod.slot_lookup(
        [{'mode1': 0, 'chain1': [9], 'mode2': 0,
          'list2': []}], acc, element, 0)
    assert outcome == 'leaf'
    assert (acc['fb0'], acc['fb8'], acc['fc0']) == \
        (1070, 400, 9)
    assert element['ref'] == 5



class PinnedConstantsRefused2015(_unittest_2015.TestCase):
    def test_pinned_constants_refused_2015(self):
        _pinned_constants_refused_2015()

if __name__ == "__main__":
    unittest.main()
