"""Tests for the node #115 indexed call loop (0x5f6b520).

RE-001 work item. Runs under pytest or under plain python3 via the
__main__ runner below (pytest is not installed on this VM).
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import indexed_call_loop_115 as subject

PACKET = (Path(__file__).resolve().parent.parent / "research"
          / "work-items" / "RE-001-indexed-call-loop-115")


def recorder(calls):
    def callee(obj, a, b, c, flag, index):
        calls.append((a, b, c, flag, index))
    return callee


class LoopTests(unittest.TestCase):
    def test_zero_count_makes_no_call(self):
        calls = []
        self.assertIsNone(subject.indexed_call_loop(
            {"count": 0}, "a", "b", "c", 7, recorder(calls)))
        self.assertEqual(calls, [])

    def test_negative_count_makes_no_call(self):
        calls = []
        subject.indexed_call_loop(
            {"count": -3}, "a", "b", "c", 7, recorder(calls))
        self.assertEqual(calls, [])

    def test_stable_count_calls_indices_in_order_with_same_args(self):
        calls = []
        subject.indexed_call_loop(
            {"count": 3}, "a", "b", "c", 7, recorder(calls))
        self.assertEqual(calls, [("a", "b", "c", 7, 0),
                                 ("a", "b", "c", 7, 1),
                                 ("a", "b", "c", 7, 2)])

    def test_single_count_calls_index_zero_only(self):
        calls = []
        subject.indexed_call_loop(
            {"count": 1}, "a", "b", "c", 0, recorder(calls))
        self.assertEqual(calls, [("a", "b", "c", 0, 0)])

    def test_flag_passes_low_byte_only(self):
        calls = []
        subject.indexed_call_loop(
            {"count": 1}, "a", "b", "c", 0x1AB, recorder(calls))
        self.assertEqual(calls[0][3], 0xAB)

    def test_count_raised_mid_loop_extends_run(self):
        calls = []

        def callee(obj, a, b, c, flag, index):
            calls.append(index)
            if index == 0:
                obj["count"] = 5
        subject.indexed_call_loop(
            {"count": 2}, "a", "b", "c", 0, callee)
        self.assertEqual(calls, [0, 1, 2, 3, 4])

    def test_count_lowered_mid_loop_ends_run_early(self):
        calls = []

        def callee(obj, a, b, c, flag, index):
            calls.append(index)
            if index == 0:
                obj["count"] = 1
        subject.indexed_call_loop(
            {"count": 5}, "a", "b", "c", 0, callee)
        self.assertEqual(calls, [0])

    def test_count_zeroed_mid_loop_stops_after_current_call(self):
        calls = []

        def callee(obj, a, b, c, flag, index):
            calls.append(index)
            obj["count"] = 0
        subject.indexed_call_loop(
            {"count": 4}, "a", "b", "c", 0, callee)
        self.assertEqual(calls, [0])

    def test_count_lowered_to_next_index_stops(self):
        # After index 0, incremented index is 1; count 1 is not > 1.
        calls = []

        def callee(obj, a, b, c, flag, index):
            calls.append(index)
            if index == 0:
                obj["count"] = 1
        subject.indexed_call_loop(
            {"count": 9}, "a", "b", "c", 0, callee)
        self.assertEqual(calls, [0])

    def test_exact_integer_fields(self):
        # count is the signed 32-bit field at +0x54 and flag is the
        # movzbl low byte read at entry: bool must not alias 1 and
        # float/str must refuse with ValueError, not crash TypeError
        # inside the masks. The flag is read before the count check,
        # so it refuses even when count makes no call; a count the
        # callee mutates to a bool refuses on the re-read.
        for count, flag in [(True, 0), (1.0, 0), ("3", 0), (None, 0),
                            (1, True), (1, 1.0), (1, "x"), (0, True)]:
            calls = []
            with self.assertRaises(ValueError):
                subject.indexed_call_loop(
                    {"count": count}, "a", "b", "c", flag,
                    recorder(calls))
            self.assertEqual(calls, [])
        calls = []

        def callee(obj, a, b, c, flag, index):
            calls.append(index)
            obj["count"] = True
        with self.assertRaises(ValueError):
            subject.indexed_call_loop(
                {"count": 3}, "a", "b", "c", 0, callee)
        self.assertEqual(calls, [0])
        # Wide/negative exact integers still wrap at native width.
        calls = []
        subject.indexed_call_loop(
            {"count": (1 << 32) + 2}, "a", "b", "c", -1,
            recorder(calls))
        self.assertEqual(calls, [("a", "b", "c", 0xFF, 0),
                                 ("a", "b", "c", 0xFF, 1)])

    def test_missing_count_raises(self):
        with self.assertRaises(ValueError):
            subject.indexed_call_loop(
                {}, "a", "b", "c", 0, recorder([]))

    def test_count_key_must_be_exact_str(self):
        # A str-subclass key hash/eq-matches "count", so plain
        # membership accepted a key that is not the field name as
        # the +0x54 field. Only the exact str spells the field.
        class SubStr(str):
            pass
        calls = []
        with self.assertRaises(ValueError):
            subject.indexed_call_loop(
                {SubStr("count"): 3}, "a", "b", "c", 0, recorder(calls))
        self.assertEqual(calls, [])

    def test_count_key_swapped_mid_loop_refuses(self):
        # The count is re-read after every call: a callee that
        # replaces the exact key with a str-subclass spelling
        # refuses on the re-read, like a deleted count.
        class SubStr(str):
            pass
        calls = []

        def callee(obj, a, b, c, flag, index):
            calls.append(index)
            if index == 0:
                obj[SubStr("count")] = obj.pop("count")
        with self.assertRaises(ValueError):
            subject.indexed_call_loop(
                {"count": 3}, "a", "b", "c", 0, callee)
        self.assertEqual(calls, [0])

    def test_packet_checks(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(records["task"], "RE-001")
        self.assertEqual(records["node"], 115)
        self.assertEqual(
            records["census"]["driver_0x5f6b520"]["direct_calls"],
            ["0x5d607a9"])
        self.assertEqual(
            records["census"]["callee_0x5f6b000"]["direct_calls"],
            ["0x5f6b565"])
        main = (PACKET / "main.txt").read_text()
        self.assertIn("endbr64", main)
        self.assertIn("call   5f6b000", main)
        site = (PACKET / "caller-site.txt").read_text()
        self.assertIn("call   5f6b520", site)
        frames = (PACKET / "frames.txt").read_text()
        self.assertIn("pc=0000000005f6b520..0000000005f6b581", frames)


class IndexedCallCountShape(unittest.TestCase):
    def test_count_deleted_mid_loop_refuses(self):
        calls = []

        def callee(obj, a, b, c, flag, index):
            calls.append(index)
            del obj["count"]

        with self.assertRaises(ValueError):
            subject.indexed_call_loop(
                {"count": 3}, "a", "b", "c", 0, callee)
        self.assertEqual(calls, [0])
        with self.assertRaises(ValueError):
            subject.indexed_call_loop(
                ["count"], "a", "b", "c", 0, recorder([]))


class IndexedCallCalleeShape(unittest.TestCase):
    def test_non_callable_callee_refuses_on_call_arm(self):
        for callee in (None, 42, "x", []):
            with self.assertRaises(ValueError):
                subject.indexed_call_loop(
                    {"count": 2}, "a", "b", "c", 0, callee)

    def test_exploding_call_lookup_refuses(self):
        # callable() probes __call__ on the callee's type: a
        # metaclass property that raises leaked the raw
        # RuntimeError instead of the ValueError refusal every
        # other malformed callee gets on the call arm.
        class Meta(type):
            @property
            def __call__(cls):
                raise RuntimeError("boom-call")

        class ExplodingCallee(metaclass=Meta):
            pass

        with self.assertRaises(ValueError):
            subject.indexed_call_loop(
                {"count": 1}, "a", "b", "c", 0, ExplodingCallee)
        # Still unchecked on the no-call arm.
        self.assertIsNone(subject.indexed_call_loop(
            {"count": 0}, "a", "b", "c", 0, ExplodingCallee))

    def test_non_callable_callee_unchecked_on_no_call_arm(self):
        # count <= 0 returns before any call, so the callee is
        # never read on that arm.
        self.assertIsNone(subject.indexed_call_loop(
            {"count": 0}, "a", "b", "c", 0, None))
        self.assertIsNone(subject.indexed_call_loop(
            {"count": -1}, "a", "b", "c", 0, None))


if __name__ == "__main__":
    unittest.main()
