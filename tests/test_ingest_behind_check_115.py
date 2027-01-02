"""Tests for the node #115 ingest-behind admission gate model.

Runnable under plain python3 (pytest is not installed on this VM):
    python3 tests/test_ingest_behind_check_115.py
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ingest_behind_check_115 as subject

PACKET = (
    Path(__file__).resolve().parents[1]
    / "research" / "work-items" / "RE-001-ingest-behind-check-115"
)


def make_third():
    return {"f20": 0x1000, "f28": 0x2008, "f40": 0x3000, "f48": 0x4008,
            "f390": None}


def make_source(count, records):
    link = {"selector": "selector-object", "array": records}
    return {"struct40": {"count": count, "link": link}}


def recording_selector(result, seen):
    def selector(selector_obj, index, rec1, rec2):
        seen.append((selector_obj, index, rec1, rec2))
        return result
    return selector


class GateTests(unittest.TestCase):
    def test_wrapper_zero_reports_bottom_message(self):
        seen = []
        status = {}
        out = subject.check_ingest_behind(
            make_source(3, [[5], [7]]), make_third(),
            recording_selector(1, seen), status)
        self.assertEqual(out["code"], 4)
        self.assertEqual(out["message"], subject.BOTTOM_MSG)
        self.assertEqual(len(subject.BOTTOM_MSG), 0x43)
        # Wrapper result is selector ^ 1, so selector 1 means wrapper 0.
        self.assertEqual(seen[0][1], 2)
        self.assertEqual(seen[0][2], (0x1000, 0x2000))
        self.assertEqual(seen[0][3], (0x3000, 0x4000))

    def test_count_one_fast_path_never_calls_selector(self):
        seen = []
        third = make_third()
        status = {"code": 9, "message": "stale"}
        out = subject.check_ingest_behind(
            make_source(1, []), third,
            recording_selector(0, seen), status)
        self.assertEqual(seen, [])
        self.assertEqual(third["f390"], 0)
        self.assertEqual(out["code"], 0)
        self.assertIsNone(out["message"])

    def test_count_zero_passes_index_minus_one_to_selector(self):
        seen = []
        third = make_third()
        out = subject.check_ingest_behind(
            make_source(0, []), third,
            recording_selector(0, seen), {})
        self.assertEqual(seen[0][1], -1)
        self.assertEqual(third["f390"], -1)
        self.assertEqual(out["code"], 0)

    def test_zero_field_in_first_record_reports_upper_message(self):
        third = make_third()
        out = subject.check_ingest_behind(
            make_source(3, [[5, 0], [7]]), third,
            recording_selector(0, []), {})
        self.assertEqual(out["code"], 4)
        self.assertEqual(out["message"], subject.UPPER_MSG)
        self.assertEqual(len(subject.UPPER_MSG), 0x76)
        self.assertIsNone(third["f390"])

    def test_zero_field_in_later_scanned_record_reports(self):
        third = make_third()
        out = subject.check_ingest_behind(
            make_source(4, [[5], [7], [0]]), third,
            recording_selector(0, []), {})
        self.assertEqual(out["message"], subject.UPPER_MSG)
        self.assertIsNone(third["f390"])

    def test_clean_scan_sets_f390_and_zeroes_status(self):
        third = make_third()
        out = subject.check_ingest_behind(
            make_source(4, [[5], [7], [9]]), third,
            recording_selector(0, []), {})
        self.assertEqual(third["f390"], 3)
        self.assertEqual(out["code"], 0)
        self.assertIsNone(out["message"])

    def test_zero_field_only_in_last_record_is_not_scanned(self):
        # The gate scans array[0:count-1]; the last of the count
        # records is skipped, so a zero field there stays clean.
        third = make_third()
        out = subject.check_ingest_behind(
            make_source(3, [[5], [7], [0]]), third,
            recording_selector(0, []), {})
        self.assertEqual(third["f390"], 2)
        self.assertEqual(out["code"], 0)

    def test_empty_inner_ranges_are_skipped(self):
        third = make_third()
        out = subject.check_ingest_behind(
            make_source(3, [[], [5]]), third,
            recording_selector(0, []), {})
        self.assertEqual(third["f390"], 2)
        self.assertEqual(out["code"], 0)

    def test_guards(self):
        with self.assertRaises(ValueError):
            subject.check_ingest_behind(
                make_source(3, [[None], [5]]), make_third(),
                recording_selector(0, []), {})
        with self.assertRaises(ValueError):
            subject.check_ingest_behind(
                make_source(3, [[5]]), make_third(),
                recording_selector(0, []), {})
        with self.assertRaises(ValueError):
            subject.check_ingest_behind(
                make_source("3", []), make_third(),
                recording_selector(0, []), {})

    def test_zero_index_avoids_selector_inputs(self):
        # 0x5ebd14f jumps past all of the wrapper's loads.
        third = {}
        source = {"struct40": {"count": (1 << 32) + 1, "link": {}}}
        out = subject.check_ingest_behind(source, third, None, {})
        self.assertEqual((out["code"], third), (0, {"f390": 0}))

    def test_gate_uses_al_but_wrapper_preserves_high_bytes(self):
        for word in (0x101, 0x80000001, -255):
            seen = []
            selector = recording_selector(word, seen)
            result = subject.wrapper_value(1, "s", (), (), selector)
            self.assertEqual(result, (word & 0xffffffff) ^ 1)
            third = make_third()
            out = subject.check_ingest_behind(make_source(2, []), third, selector, {})
            self.assertEqual(out["message"], subject.BOTTOM_MSG)
            self.assertIsNone(third["f390"])

    def test_scan_uses_reloaded_count_with_original_array_and_index(self):
        for initial, later, records, error in (
            (4, 2, [[8], [0]], False),
            (2, 3, [[8], [1 << 64]], True),
            (3, 0xffffffff, [], False),
        ):
            source = make_source(initial, records)
            third = make_third()

            def selector(_, index, rec1, rec2):
                self.assertEqual(index, initial - 1)
                # R14 retains the link, while the count reload uses a
                # second load through source + 0x40.
                source["struct40"] = {"count": later}
                return 0

            out = subject.check_ingest_behind(source, third, selector, {})
            self.assertEqual(out["message"], subject.UPPER_MSG if error else None)
            self.assertEqual(third["f390"], None if error else initial - 1)

    def test_qword_zero_stops_before_missing_later_record(self):
        third = make_third()
        out = subject.check_ingest_behind(
            make_source(3, [[1 << 64]]), third, recording_selector(0, []), {})
        self.assertEqual(out["message"], subject.UPPER_MSG)
        self.assertIsNone(third["f390"])

    def test_native_width_reads(self):
        # Count is signed32 at struct + 0x650: 2**32 + 1 reads as 1,
        # so the fast path runs and the selector is never called.
        seen = []
        third = make_third()
        out = subject.check_ingest_behind(
            make_source((1 << 32) + 1, []), third,
            recording_selector(0, seen), {})
        self.assertEqual(seen, [])
        self.assertEqual(third["f390"], 0)
        self.assertEqual(out["code"], 0)
        # Third-object fields are qwords; count 2**32 + 3 reads as 3.
        seen = []
        third = make_third()
        third["f20"] += 1 << 64
        third["f28"] += 1 << 64
        out = subject.check_ingest_behind(
            make_source((1 << 32) + 3, [[5], [7]]), third,
            recording_selector(0, seen), {})
        self.assertEqual(seen[0][1], 2)
        self.assertEqual(seen[0][2], (0x1000, 0x2000))
        self.assertEqual(third["f390"], 2)
        # Wrapper index is 32-bit: 2**32 reads as 0 (no selector
        # call), 2**32 + 2 reads as 2, raw -2**32 reads as 0.
        seen = []
        self.assertEqual(
            subject.wrapper_value(1 << 32, "obj", None, None,
                                  recording_selector(0, seen)), 1)
        self.assertEqual(seen, [])
        self.assertEqual(
            subject.wrapper_value((1 << 32) + 2, "obj", None, None,
                                  recording_selector(0, seen)), 1)
        self.assertEqual(seen[0][1], 2)


class StatusBuilderTests(unittest.TestCase):
    def test_empty_second_slice_is_not_joined(self):
        out = subject.build_status({}, 4, 0, 0, "msg", "")
        self.assertEqual(out["message"], "msg")
        self.assertEqual(
            (out["code"], out["byte1"], out["byte2"],
             out["word3"], out["byte5"]),
            (4, 0, 0, 0, 0))

    def test_nonempty_second_slice_joins_with_colon_space(self):
        out = subject.build_status({}, 4, 0, 0, "first", "second")
        self.assertEqual(out["message"], "first: second")

    def test_previous_message_is_replaced(self):
        out = {"message": "stale", "code": 9}
        subject.build_status(out, 4, 0, 0, "fresh", "")
        self.assertEqual(out["message"], "fresh")
        self.assertEqual(out["code"], 4)

    def test_status_bytes_exact_and_unmutated_on_refusal(self):
        for bad in (True, 1.0, "4"):
            out = {"code": 9, "message": "stale"}
            with self.assertRaises(ValueError):
                subject.build_status(out, 4, bad, 0, "msg", "")
            self.assertEqual(out, {"code": 9, "message": "stale"})
        out = subject.build_status({}, 0x104, 0x100, -1, "msg", "")
        self.assertEqual((out["code"], out["byte1"], out["byte2"]),
                         (4, 0, 0xFF))
        with self.assertRaises(ValueError):
            subject.wrap32(True)

    def test_status_messages_refuse_surrogate_and_nul(self):
        # The builder stores a fresh NUL-terminated copy of the
        # joined slices: a lone surrogate cannot encode into
        # that copy and an embedded NUL ends the stored string
        # early, so both refuse before out is touched.
        for msg1, msg2 in (("bad\ud800msg", ""),
                           ("msg", "bad\udfff"),
                           ("bad\x00msg", "tail"),
                           ("msg", "bad\x00tail")):
            out = {"code": 9, "message": "stale"}
            with self.assertRaises(ValueError):
                subject.build_status(out, 4, 0, 0, msg1, msg2)
            self.assertEqual(out, {"code": 9, "message": "stale"})
        out = subject.build_status({}, 4, 0, 0, "msg", "tail")
        self.assertEqual(out["message"], "msg: tail")


class ExactShapeTests(unittest.TestCase):
    def test_lying_shapes_refuse_before_stores(self):
        class LyingDict(dict):
            def __getitem__(self, key):
                return {"count": 1, "link": {}}

            def __setitem__(self, key, value):
                pass

        class LyingInt(int):
            def __and__(self, mask):
                return 0

        class LyingStr(str):
            def __str__(self):
                return "invented"

        third = make_third()
        status = {}
        for source, thr, selector, stat in (
                (LyingDict(make_source(3, [[5], [7]])), third,
                 recording_selector(0, []), status),
                (make_source(3, [[5], [7]]), LyingDict(third),
                 recording_selector(0, []), status),
                (make_source(3, [[5], [7]]), third,
                 recording_selector(0, []), LyingDict(status)),
                (make_source(LyingInt(3), [[5], [7]]), third,
                 recording_selector(0, []), status),
                (make_source(3, [[5], [7]]), third, "selector",
                 status),
                (make_source(3, "ab"), third,
                 recording_selector(0, []), status),
                (make_source(3, [[5], "x"]), third,
                 recording_selector(0, []), status),
                (make_source(3, [[LyingInt(5)], [7]]), third,
                 recording_selector(0, []), status)):
            with self.assertRaises(ValueError):
                subject.check_ingest_behind(source, thr, selector,
                                            stat)
        self.assertEqual(status, {})
        self.assertIsNone(third["f390"])
        with self.assertRaises(ValueError):
            subject.wrapper_value(1, "s", (), (),
                                  lambda *args: LyingInt(0))
        with self.assertRaises(ValueError):
            subject.build_status(LyingDict(), 4, 0, 0, "msg", "")
        with self.assertRaises(ValueError):
            subject.build_status({}, 4, 0, 0, LyingStr("msg"), "")
        with self.assertRaises(ValueError):
            subject.clean_status([])


    def test_missing_and_subclass_key_fields_refuse_as_value_error(self):
        class LyingKey(str):
            pass

        def drop(container, key):
            def mutate(source, third):
                container(source, third).pop(key)
            return mutate

        cases = (
            drop(lambda s, t: s, "struct40"),
            drop(lambda s, t: s["struct40"], "count"),
            drop(lambda s, t: s["struct40"], "link"),
            drop(lambda s, t: s["struct40"]["link"], "selector"),
            drop(lambda s, t: s["struct40"]["link"], "array"),
            drop(lambda s, t: t, "f20"),
            drop(lambda s, t: t, "f28"),
            drop(lambda s, t: t, "f40"),
            drop(lambda s, t: t, "f48"),
        )
        for mutate in cases:
            source = make_source(3, [[5], [7]])
            third = make_third()
            status = {}
            mutate(source, third)
            with self.assertRaises(ValueError):
                subject.check_ingest_behind(
                    source, third, recording_selector(0, []), status)
            self.assertEqual(status, {})
            self.assertIsNone(third["f390"])

        # A str-subclass key hashes/compares equal to the field
        # name, so it must not spell the modelled field.
        source = make_source(3, [[5], [7]])
        source[LyingKey("struct40")] = source.pop("struct40")
        with self.assertRaises(ValueError):
            subject.check_ingest_behind(
                source, make_third(), recording_selector(0, []), {})
        third = make_third()
        third[LyingKey("f20")] = third.pop("f20")
        with self.assertRaises(ValueError):
            subject.check_ingest_behind(
                make_source(3, [[5], [7]]), third,
                recording_selector(0, []), {})
        self.assertIsNone(third["f390"])

        # Intact shapes still take the clean path unchanged.
        third = make_third()
        out = subject.check_ingest_behind(
            make_source(3, [[5], [7]]), third,
            recording_selector(0, []), {})
        self.assertEqual(out["code"], 0)
        self.assertEqual(third["f390"], 2)


class PacketTests(unittest.TestCase):
    def test_records_are_semantic_only(self):
        record = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        self.assertEqual(record["task"], "RE-001")
        starts = [w["start"] for w in record["windows"]]
        self.assertEqual(starts, [0x5ebd1c0, 0x5ebd130, 0x61cf670])
        blob = json.dumps(record)
        self.assertNotIn("endbr64", blob)
        self.assertNotIn("movq", blob)

    def test_message_lengths_match_rodata(self):
        self.assertEqual(len(subject.BOTTOM_MSG), 0x43)
        self.assertEqual(len(subject.UPPER_MSG), 0x76)


if __name__ == "__main__":
    unittest.main()
