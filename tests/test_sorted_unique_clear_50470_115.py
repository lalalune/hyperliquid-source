"""Tests for the node #115 sorted-unique clear model (0x5d50470, RE-001)."""
import sys
import unittest

from tools.sorted_unique_clear_50470_115 import (
    NullObjectError, clear_container)


def new_tracker():
    return {"disposed": [], "head_calls": [], "chain_calls": [],
            "chain_deleted": []}


def obj(flag=True, pairs=(), capacity=64, buffer=True,
        head=None, head_args=(0, 0), chain=()):
    return {"flag": flag, "pairs": list(pairs),
            "capacity_bytes": capacity, "buffer_present": buffer,
            "head": head, "head_args": head_args,
            "chain": list(chain)}


class SortedUniqueClearTest(unittest.TestCase):
    def test_flag_clear_frees_only(self):
        tracker = new_tracker()
        o = obj(flag=False, pairs=[(9, 90)], head="h", head_args=(1, 2),
                chain=[{"func": "c1", "args": (3, 4)}])
        out = clear_container(o, tracker)
        self.assertEqual(tracker["disposed"], [])
        self.assertEqual(tracker["head_calls"], [])
        self.assertEqual(tracker["chain_calls"], [])
        self.assertEqual(out, {"freed_bytes": 64, "tail": True})
        self.assertEqual(o["head"], "h")  # untouched on this path
        self.assertEqual(len(o["chain"]), 1)
        self.assertFalse(o["flag"])

    def test_empty_range_flag_set_runs_virtual_phase(self):
        tracker = new_tracker()
        o = obj(flag=True, pairs=[], head="h", head_args=(10, 20),
                chain=[{"func": "c1", "args": (30, 40)}])
        out = clear_container(o, tracker)
        self.assertEqual(tracker["disposed"], [])
        self.assertEqual(tracker["head_calls"], [("h", 10, 20)])
        self.assertEqual(tracker["chain_calls"], [("c1", 30, 40)])
        self.assertEqual(tracker["chain_deleted"], [32])
        self.assertIsNone(o["head"])
        self.assertEqual(o["chain"], [])
        self.assertEqual(out["freed_bytes"], 64)

    def test_sort_unique_dispose_order(self):
        tracker = new_tracker()
        o = obj(pairs=[(5, 50), (2, 20), (5, 50), (1, 10), (2, 21),
                       (5, 49)])
        clear_container(o, tracker)
        # Sorted: (1,10),(2,20),(2,21),(5,49),(5,50),(5,50);
        # the duplicate (5,50) is disposed once.
        self.assertEqual(tracker["disposed"],
                         [(1, 10), (2, 20), (2, 21), (5, 49), (5, 50)])
        self.assertEqual(o["pairs"], [])

    def test_no_duplicates_all_disposed_sorted(self):
        tracker = new_tracker()
        o = obj(pairs=[(9, 1), (3, 7), (4, 4)])
        clear_container(o, tracker)
        self.assertEqual(tracker["disposed"], [(3, 7), (4, 4), (9, 1)])

    def test_single_element(self):
        tracker = new_tracker()
        o = obj(pairs=[(7, 70)])
        clear_container(o, tracker)
        self.assertEqual(tracker["disposed"], [(7, 70)])

    def test_all_duplicates_disposed_once(self):
        tracker = new_tracker()
        o = obj(pairs=[(4, 40), (4, 40), (4, 40)])
        clear_container(o, tracker)
        self.assertEqual(tracker["disposed"], [(4, 40)])

    def test_duplicate_at_end(self):
        tracker = new_tracker()
        o = obj(pairs=[(1, 10), (2, 20), (2, 20)])
        clear_container(o, tracker)
        self.assertEqual(tracker["disposed"], [(1, 10), (2, 20)])

    def test_same_first_different_second_both_kept(self):
        tracker = new_tracker()
        o = obj(pairs=[(5, 51), (5, 50)])
        clear_container(o, tracker)
        self.assertEqual(tracker["disposed"], [(5, 50), (5, 51)])

    def test_chain_order_and_delete_sizes(self):
        tracker = new_tracker()
        o = obj(pairs=[], head="h", head_args=(1, 2),
                chain=[{"func": "c1", "args": (3, 4)},
                       {"func": "c2", "args": (5, 6)}])
        clear_container(o, tracker)
        self.assertEqual(tracker["head_calls"], [("h", 1, 2)])
        self.assertEqual(tracker["chain_calls"],
                         [("c1", 3, 4), ("c2", 5, 6)])
        self.assertEqual(tracker["chain_deleted"], [32, 32])

    def test_head_loaded_once_after_disposal_before_arguments(self):
        # 0x5d5059d..0x5d505b0 tests and calls the same RAX. The
        # object must now be an exact dict (a Traced dict subclass
        # is refused by _exact_keys, covered below), so pin the
        # observable outcome per head spelling instead of tracing
        # reads: a callable head is called once after disposal, a
        # non-pointer head and the flag-zero path never call it.
        loaded = (1 << 32, 3, 4)
        for flag, head, expected_calls in (
            (True, loaded[0], [loaded]),
            (True, 1 << 64, []),
            (False, loaded[0], []),
        ):
            with self.subTest(flag=flag, head=head):
                tracker = new_tracker()
                o = obj(flag=flag, pairs=[(1, 10)], head=head,
                        head_args=(3, 4))
                clear_container(o, tracker)
                self.assertEqual(tracker["head_calls"], expected_calls)
                self.assertEqual(
                    tracker["disposed"],
                    [(1, 10)] if flag else [])

    def test_null_head_skips_head_and_chain(self):
        # 0x5d505a4: a null head jumps straight to 0x5d505e4, which
        # zeroes +0x00 and +0x18 without walking the +0x18 chain, so
        # the chain nodes are abandoned, never called or deleted.
        tracker = new_tracker()
        o = obj(pairs=[], head=None,
                chain=[{"func": "c1", "args": (3, 4)}])
        clear_container(o, tracker)
        self.assertEqual(tracker["head_calls"], [])
        self.assertEqual(tracker["chain_calls"], [])
        self.assertEqual(tracker["chain_deleted"], [])
        self.assertEqual(o["chain"], [])  # pointer zeroed, nodes abandoned

    def test_null_qword_head_skips_head_and_chain(self):
        # The +0x00 head is a qword function pointer: a plain 0
        # (or 2**64 wrapping to it) is the same null as None, so
        # neither the head call nor the chain walk runs.
        for head in (0, 1 << 64):
            tracker = new_tracker()
            o = obj(pairs=[], head=head,
                    chain=[{"func": "c1", "args": (3, 4)}])
            clear_container(o, tracker)
            self.assertEqual(tracker["head_calls"], [])
            self.assertEqual(tracker["chain_calls"], [])
            self.assertEqual(tracker["chain_deleted"], [])
            self.assertIsNone(o["head"])
            self.assertEqual(o["chain"], [])

    def test_no_buffer_nothing_freed(self):
        tracker = new_tracker()
        o = obj(pairs=[], buffer=False)
        out = clear_container(o, tracker)
        self.assertIsNone(out["freed_bytes"])
        self.assertTrue(out["tail"])

    def test_second_clear_frees_again(self):
        # The routine never clears +0x28, so a flag-cleared object
        # frees its buffer again on a second clear.
        tracker = new_tracker()
        o = obj(flag=True, pairs=[])
        clear_container(o, tracker)
        out = clear_container(o, tracker)
        self.assertEqual(out["freed_bytes"], 64)
        self.assertEqual(tracker["head_calls"], [])

    def test_native_width_flag_pairs_and_freed(self):
        # Flag byte 256 reads as clear: free-only path.
        tracker = new_tracker()
        o = obj(flag=256, pairs=[(9, 90)], capacity=(1 << 64) + 64)
        out = clear_container(o, tracker)
        self.assertEqual(tracker["disposed"], [])
        self.assertEqual(out["freed_bytes"], 64)
        # Pair qwords: wrapped duplicates dedupe to one copy.
        tracker = new_tracker()
        o = obj(flag=257, pairs=[((1 << 64) + 9, 90), (9, 90),
                                 (9, (1 << 64) + 90)])
        clear_container(o, tracker)
        self.assertEqual(tracker["disposed"], [(9, 90)])

    def test_null_object_guard(self):
        with self.assertRaises(NullObjectError):
            clear_container(None, new_tracker())



class NativeWidthExactnessTest(unittest.TestCase):
    def test_bool_pair_refused_before_any_disposal(self):
        tracker = new_tracker()
        o = obj(pairs=[(1, 10), (True, 20)], head="h")
        with self.assertRaises(ValueError):
            clear_container(o, tracker)
        self.assertEqual(tracker["disposed"], [])
        self.assertTrue(o["flag"])
        self.assertEqual(o["head"], "h")

    def test_bool_capacity_refused_before_disposal(self):
        tracker = new_tracker()
        o = obj(pairs=[(1, 10)], capacity=True)
        with self.assertRaises(ValueError):
            clear_container(o, tracker)
        self.assertEqual(tracker["disposed"], [])

    def test_unread_arms_stay_unread(self):
        # Flag-zero path never reads the pairs; an absent buffer
        # never reads the capacity qword.
        tracker = new_tracker()
        o = obj(flag=False, pairs=[(True, True)], capacity=True,
                buffer=False)
        out = clear_container(o, tracker)
        self.assertEqual(out, {"freed_bytes": None, "tail": True})

    def test_float_flag_and_wide_pair_wrap(self):
        tracker = new_tracker()
        with self.assertRaises(ValueError):
            clear_container(obj(flag=1.0), tracker)
        tracker = new_tracker()
        o = obj(pairs=[((1 << 64) + 1, 10)])
        clear_container(o, tracker)
        self.assertEqual(tracker["disposed"], [(1, 10)])


class OrderedExactValidationTest(unittest.TestCase):
    def test_malformed_head_args_refused_after_disposal(self):
        for malformed in ((1,), b"\x01\x02"):
            with self.subTest(malformed=malformed):
                tracker = new_tracker()
                o = obj(pairs=[(1, 10)], head="h", head_args=malformed)
                with self.assertRaises(ValueError):
                    clear_container(o, tracker)
                self.assertEqual(tracker["disposed"], [(1, 10)])
                self.assertEqual(tracker["head_calls"], [])
                self.assertFalse(o["flag"])
                self.assertEqual(o["pairs"], [])
                self.assertEqual(o["head"], "h")

    def test_malformed_chain_node_refused_after_head_call(self):
        tracker = new_tracker()
        o = obj(pairs=[(1, 10)], head="h", head_args=(1, 2),
                chain=[{"func": "c1", "args": b"\x03\x04"}])
        with self.assertRaises(ValueError):
            clear_container(o, tracker)
        self.assertEqual(tracker["disposed"], [(1, 10)])
        self.assertEqual(tracker["head_calls"], [("h", 1, 2)])
        self.assertEqual(tracker["chain_calls"], [])
        self.assertFalse(o["flag"])
        self.assertEqual(o["pairs"], [])

    def test_later_malformed_chain_node_refused_at_its_read(self):
        tracker = new_tracker()
        o = obj(pairs=[], head="h", head_args=(1, 2),
                chain=[{"func": "c1", "args": (3, 4)},
                       {"func": "c2", "args": (5,)}])
        with self.assertRaises(ValueError):
            clear_container(o, tracker)
        self.assertEqual(tracker["head_calls"], [("h", 1, 2)])
        self.assertEqual(tracker["chain_calls"], [("c1", 3, 4)])
        self.assertEqual(tracker["chain_deleted"], [32])

    def test_bytes_pair_refused_before_disposal(self):
        tracker = new_tracker()
        o = obj(pairs=[b"\x01\x0a"], head="h")
        with self.assertRaises(ValueError):
            clear_container(o, tracker)
        self.assertEqual(tracker["disposed"], [])
        self.assertTrue(o["flag"])

    def test_null_head_leaves_head_args_and_chain_unread(self):
        tracker = new_tracker()
        o = obj(pairs=[(1, 10)], head=None, head_args=(1,),
                chain=[{"func": "c1", "args": None}])
        out = clear_container(o, tracker)
        self.assertEqual(tracker["disposed"], [(1, 10)])
        self.assertEqual(out, {"freed_bytes": 64, "tail": True})

    def test_callbacks_observe_ordered_live_virtual_reads(self):
        tracker = new_tracker()
        o = obj(pairs=[(1, 10)], head="old_head", head_args=(1, 2),
                chain=[{"func": "old_chain", "args": (3, 4)}])

        def observe_append(frame, event, arg):
            if event != "c_call":
                return
            target = getattr(arg, "__self__", None)
            if target is tracker["disposed"]:
                o["head"] = "new_head"
                o["head_args"] = (91, 92)
            elif target is tracker["head_calls"]:
                o["chain"] = [
                    {"func": "new_chain", "args": (93, 94)},
                    {"func": "c2", "args": (5, 6)}]
            elif target is tracker["chain_calls"] and not tracker["chain_calls"]:
                o["chain"][1]["args"] = (97, 98)

        previous_profile = sys.getprofile()
        sys.setprofile(observe_append)
        try:
            clear_container(o, tracker)
        finally:
            sys.setprofile(previous_profile)
        self.assertEqual(tracker["disposed"], [(1, 10)])
        self.assertEqual(tracker["head_calls"], [("new_head", 91, 92)])
        self.assertEqual(tracker["chain_calls"],
                         [("new_chain", 93, 94), ("c2", 97, 98)])
        self.assertEqual(tracker["chain_deleted"], [32, 32])


class ExactKeySetsTest(unittest.TestCase):
    def test_missing_and_extra_object_keys_refused(self):
        # A missing read field refuses with ValueError, not a raw
        # KeyError; extra or non-string keys refuse beside the shape.
        for mutate in (lambda o: o.pop("flag"),
                       lambda o: o.pop("buffer_present"),
                       lambda o: o.pop("capacity_bytes"),
                       lambda o: o.pop("pairs"),
                       lambda o: o.__setitem__("extra", 1),
                       lambda o: o.__setitem__(1, 0),
                       lambda o: o.__setitem__("buffer_present", 1)):
            tracker = new_tracker()
            o = obj(pairs=[(1, 10)])
            mutate(o)
            with self.assertRaises(ValueError):
                clear_container(o, tracker)
            self.assertEqual(tracker["disposed"], [])

    def test_extra_tracker_and_chain_node_keys_refused(self):
        tracker = new_tracker()
        tracker["extra"] = []
        with self.assertRaises(ValueError):
            clear_container(obj(pairs=[(1, 10)]), tracker)
        tracker = new_tracker()
        o = obj(pairs=[], head="h",
                chain=[{"func": "c1", "args": (3, 4), "extra": 1}])
        with self.assertRaises(ValueError):
            clear_container(o, tracker)
        self.assertEqual(tracker["head_calls"], [("h", 0, 0)])
        self.assertEqual(tracker["chain_calls"], [])

    def test_dict_subclass_object_and_tracker_refused(self):
        # _exact_keys claims an exact map: a dict subclass can
        # spell flag/pairs/head (or tracker logs) through its
        # own __getitem__/get/setitem, so neither the object
        # nor the tracker may be one.
        class LyingDict(dict):
            pass

        tracker = new_tracker()
        with self.assertRaises(ValueError):
            clear_container(LyingDict(obj(pairs=[(1, 10)])), tracker)
        self.assertEqual(tracker["disposed"], [])
        with self.assertRaises(ValueError):
            clear_container(obj(pairs=[(1, 10)]),
                            LyingDict(new_tracker()))

    def test_unread_fields_may_be_absent(self):
        # Flag-zero free-only path: pairs/head/head_args/chain and
        # an absent buffer's capacity stay unread, present or absent.
        tracker = new_tracker()
        o = {"flag": False, "buffer_present": False}
        out = clear_container(o, tracker)
        self.assertEqual(out, {"freed_bytes": None, "tail": True})



class StaticExactMapRefusalTest(unittest.TestCase):
    def test_refusal_never_renders_refused_value(self):
        # The exact-map refusal must not render the refused object/
        # tracker (or its keys) with %r: a raising __repr__ would
        # replace the ValueError and run repr side effects on refusal.
        class Evil:
            calls = 0

            def __repr__(self):
                type(self).calls += 1
                raise RuntimeError("repr boom")

        class EvilStr(str):
            calls = 0

            def __repr__(self):
                type(self).calls += 1
                raise RuntimeError("repr boom")

        def refuses(fn):
            Evil.calls = 0
            EvilStr.calls = 0
            with self.assertRaises(ValueError):
                fn()
            self.assertEqual(Evil.calls, 0)
            self.assertEqual(EvilStr.calls, 0)

        # Object arm: non-dict object, and non-plain-str key.
        refuses(lambda: clear_container(Evil(), new_tracker()))
        bad = obj(pairs=[(1, 10)])
        bad[EvilStr("extra")] = 1
        tracker = new_tracker()
        refuses(lambda: clear_container(bad, tracker))
        self.assertEqual(tracker["disposed"], [])

        # Tracker arm: refused before disposal/mutation.
        good = obj(pairs=[(1, 10)])
        refuses(lambda: clear_container(good, Evil()))
        self.assertTrue(good["flag"])
        self.assertEqual(good["pairs"], [(1, 10)])

        # Well-formed input is unchanged.
        tracker = new_tracker()
        out = clear_container(obj(pairs=[(1, 10)]), tracker)
        self.assertEqual(tracker["disposed"], [(1, 10)])
        self.assertEqual(out, {"freed_bytes": 64, "tail": True})


class NativeReloadAndCallWidthTest(unittest.TestCase):
    def _clear_with_callback(self, o, tracker, log, callback):
        # Run callback as the native callee recorded in tracker[log].
        def observe(frame, event, arg):
            if event == "c_call" and \
                    getattr(arg, "__self__", None) is tracker[log]:
                callback(o)

        previous_profile = sys.getprofile()
        sys.setprofile(observe)
        try:
            return clear_container(o, tracker)
        finally:
            sys.setprofile(previous_profile)

    def test_buffer_and_capacity_reloaded_after_callbacks(self):
        # +0x28 is reloaded at 0x5d5058f (after the disposers) and
        # 0x5d505e0 (after the head/chain calls); +0x38 is first
        # loaded at 0x5d50490, just before the delete.
        for log, head in (("disposed", None), ("disposed", "h"),
                          ("head_calls", "h"), ("chain_calls", "h")):
            for present, capacity, freed in ((True, 128, 128),
                                             (False, 64, None)):
                with self.subTest(log=log, head=head, present=present):
                    tracker = new_tracker()
                    o = obj(pairs=[(1, 10)], head=head,
                            chain=[{"func": "c1", "args": (3, 4)}])
                    out = self._clear_with_callback(
                        o, tracker, log,
                        lambda o: o.update(buffer_present=present,
                                           capacity_bytes=capacity))
                    self.assertEqual(tracker["disposed"], [(1, 10)])
                    self.assertEqual(
                        out, {"freed_bytes": freed, "tail": True})

    def test_buffer_installed_by_callback_is_freed(self):
        tracker = new_tracker()
        o = obj(pairs=[], buffer=False, head="h")
        out = self._clear_with_callback(
            o, tracker, "head_calls",
            lambda o: o.update(buffer_present=True, capacity_bytes=48))
        self.assertEqual(out["freed_bytes"], 48)

    def test_virtual_call_operands_are_qwords(self):
        # 0x5d5059d/0x5d505a6/0x5d505aa and 0x5d505c0/0x5d505c4/
        # 0x5d505c8 are all 64-bit loads.
        wide = 1 << 64
        tracker = new_tracker()
        o = obj(pairs=[], head=wide + 7, head_args=(wide + 1, -1),
                chain=[{"func": wide + 8, "args": (-2, wide)}])
        clear_container(o, tracker)
        self.assertEqual(tracker["head_calls"], [(7, 1, wide - 1)])
        self.assertEqual(tracker["chain_calls"], [(8, wide - 2, 0)])

    def test_non_qword_virtual_operands_refused_at_their_read(self):
        for bad in (False, True, 0.0, 1.0):
            with self.subTest(bad=bad):
                for fields in ({"head": bad}, {"head_args": (bad, 2)},
                               {"head_args": (1, bad)}):
                    tracker = new_tracker()
                    o = obj(pairs=[(1, 10)], head="h", head_args=(1, 2))
                    o.update(fields)
                    with self.assertRaises(ValueError):
                        clear_container(o, tracker)
                    self.assertEqual(tracker["disposed"], [(1, 10)])
                    self.assertEqual(tracker["head_calls"], [])
                for node in ({"func": bad, "args": (3, 4)},
                             {"func": "c1", "args": (bad, 4)},
                             {"func": "c1", "args": (3, bad)}):
                    tracker = new_tracker()
                    o = obj(pairs=[], head="h", chain=[node])
                    with self.assertRaises(ValueError):
                        clear_container(o, tracker)
                    self.assertEqual(tracker["head_calls"], [("h", 0, 0)])
                    self.assertEqual(tracker["chain_calls"], [])


if __name__ == "__main__":
    unittest.main()
