"""Tests for the node #115 lazy-materialize predicate (0x5f77190).

RE-001 work item. Runs under pytest or under plain python3 via the
__main__ runner below (pytest is not installed on this VM).
"""

import json
import runpy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import lazy_materialize_predicate_115 as subject

PACKET = (Path(__file__).resolve().parent.parent / "research"
          / "work-items" / "RE-001-lazy-materialize-predicate-115")


def elt(**over):
    base = {"flag": 0, "p78": 0, "p08": 0,
            "f80": None, "f88": None, "f90": None,
            "f98": None, "fa0": None}
    base.update(over)
    return base


def result(**over):
    base = {"f58": 11, "f68": 22, "f48": 33, "f40": 44, "f78": 55}
    base.update(over)
    return base


class PredicateTests(unittest.TestCase):
    def test_cached_flag_returns_zero_without_oracle_call(self):
        calls = []
        e = elt(flag=1)
        self.assertEqual(
            subject.lazy_materialize_predicate(
                {}, e, lambda o, x: calls.append(1) or (0, result())), 0)
        self.assertEqual(calls, [])
        self.assertEqual(e["flag"], 1)

    def test_nonzero_p78_returns_zero_without_oracle_call_and_flag_stays(self):
        calls = []
        e = elt(p78=7)
        self.assertEqual(
            subject.lazy_materialize_predicate(
                {}, e, lambda o, x: calls.append(1) or (0, result())), 0)
        self.assertEqual(calls, [])
        self.assertEqual(e["flag"], 0)

    def test_fresh_success_copies_all_five_fields_and_returns_one(self):
        e = elt()
        self.assertEqual(
            subject.lazy_materialize_predicate(
                {}, e, lambda o, x: (0, result())), 1)
        self.assertEqual(e["flag"], 1)
        self.assertEqual(
            (e["f80"], e["f88"], e["f98"], e["f90"], e["fa0"]),
            (11, 22, 33, 44, 55))

    def test_fresh_success_null_result_returns_zero_but_flag_set(self):
        e = elt()
        self.assertEqual(
            subject.lazy_materialize_predicate(
                {}, e, lambda o, x: (0, None)), 0)
        self.assertEqual(e["flag"], 1)
        self.assertIsNone(e["f80"])

    def test_error_status_returns_zero_records_report_and_sets_flag(self):
        errors = []
        e = elt(p08=0xFFFFFFFFFFFFFFFF)
        self.assertEqual(
            subject.lazy_materialize_predicate(
                {"error_target": "tgt"}, e,
                lambda o, x: (9, result()), error_calls=errors), 0)
        self.assertEqual(e["flag"], 1)
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]["code"], 3)
        self.assertEqual(errors[0]["target"], "tgt")
        self.assertEqual(errors[0]["masked_p08"], 0x3FFFFFFFFFFFFFFF)
        self.assertEqual(errors[0]["status"], 9)

    def test_second_call_after_success_is_cached(self):
        calls = []
        e = elt()
        oracle = lambda o, x: calls.append(1) or (0, result())
        self.assertEqual(subject.lazy_materialize_predicate({}, e, oracle), 1)
        self.assertEqual(subject.lazy_materialize_predicate({}, e, oracle), 0)
        self.assertEqual(len(calls), 1)

    def test_second_call_after_error_is_cached(self):
        calls = []
        e = elt()
        oracle = lambda o, x: calls.append(1) or (4, None)
        self.assertEqual(subject.lazy_materialize_predicate({}, e, oracle), 0)
        self.assertEqual(subject.lazy_materialize_predicate({}, e, oracle), 0)
        self.assertEqual(len(calls), 1)

    def test_retry_after_p78_path_then_success(self):
        calls = []
        e = elt(p78=5)
        oracle = lambda o, x: calls.append(1) or (0, result())
        self.assertEqual(subject.lazy_materialize_predicate({}, e, oracle), 0)
        e["p78"] = 0
        self.assertEqual(subject.lazy_materialize_predicate({}, e, oracle), 1)
        self.assertEqual(len(calls), 1)
        self.assertEqual(e["f80"], 11)

    def test_masked_p08_keeps_low_62_bits_only(self):
        errors = []
        e = elt(p08=0xC000000000000005)
        subject.lazy_materialize_predicate(
            {}, e, lambda o, x: (1, None), error_calls=errors)
        self.assertEqual(errors[0]["masked_p08"], 5)

    def test_missing_field_is_guarded(self):
        e = elt()
        del e["p78"]
        with self.assertRaises(ValueError):
            subject.lazy_materialize_predicate({}, e, lambda o, x: (0, None))
        e = elt()
        with self.assertRaises(ValueError):
            subject.lazy_materialize_predicate(
                {}, e, lambda o, x: (0, {"f58": 1}))

    def test_missing_copy_source_leaves_element_fields_untouched(self):
        # A result missing a later copy source raises the model-only
        # ValueError; the earlier fields must not already be
        # overwritten, since the set flag makes the half-copied
        # element unretryable.
        e = elt(f80=101, f88=102, f98=103, f90=104, fa0=105)
        with self.assertRaises(ValueError):
            subject.lazy_materialize_predicate(
                {}, e, lambda o, x: (0, {"f58": 1, "f68": 2}))
        self.assertEqual(
            (e["f80"], e["f88"], e["f98"], e["f90"], e["fa0"]),
            (101, 102, 103, 104, 105))
        self.assertEqual(e["flag"], 1)

    def test_flag_and_status_are_read_as_bytes(self):
        def run(flag, status):
            errors = []
            value = subject.lazy_materialize_predicate({}, elt(flag=flag), lambda obj, e: (status, result()), error_calls=errors)
            return value, errors

        self.assertEqual(run(0x100, 0)[0], 1)
        self.assertEqual(run(0x101, 0)[0], 0)
        self.assertEqual(run(0, 0x100)[0], 1)
        value, errors = run(0, 0x101)
        self.assertEqual(value, 0)
        self.assertEqual(errors[0]["status"], 1)

    def test_p78_and_copies_are_read_as_qwords(self):
        # cmpq $0x0,0x78(%rsi) at 0x5f771c0 and the qword copy
        # movs at 0x5f7722b..0x5f77260: only low 64 bits count.
        calls = []
        e = elt(p78=1 << 64)
        self.assertEqual(
            subject.lazy_materialize_predicate(
                {}, e, lambda o, x: calls.append(1) or (0, result())), 1)
        self.assertEqual(len(calls), 1)
        e = elt(p78=(1 << 64) + 7)
        self.assertEqual(
            subject.lazy_materialize_predicate(
                {}, e, lambda o, x: calls.append(1) or (0, result())), 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(e["flag"], 0)
        e = elt()
        big = result(f58=(1 << 64) + 11, f78=(2 << 64) + 55)
        self.assertEqual(
            subject.lazy_materialize_predicate(
                {}, e, lambda o, x: (0, big)), 1)
        self.assertEqual((e["f80"], e["fa0"]), (11, 55))

    def test_compare_precedes_attempt_store(self):
        # Observe the comparison without changing the byte value or result.
        class Status(int):
            def __and__(self, mask):
                return Status(int(self) & mask)

            def __ne__(self, other):
                observations.append(e["flag"])
                return int(self) != other

        for byte in (0, 255):
            e, observations = elt(), []
            subject.lazy_materialize_predicate({}, e, lambda o, x: (Status(byte), result()))
            self.assertEqual(observations, [0])
            self.assertEqual(e["flag"], 1)

    def test_all_status_bytes_mark_one_attempt(self):
        for byte in range(256):
            e, errors, calls = elt(), [], []

            def oracle(obj, element):
                calls.append(element["flag"])
                return byte, result()

            run = subject.lazy_materialize_predicate
            self.assertEqual(run({}, e, oracle, errors), int(byte == 0))
            self.assertEqual(e["flag"], 1)
            self.assertEqual(run({}, e, oracle, errors), 0)
            self.assertEqual(calls, [0])
            self.assertEqual([err["status"] for err in errors], [byte] if byte else [])

    def test_status_gate_rejects_reordering_and_wrong_record(self):
        check = runpy.run_path(str(PACKET / "verify.py"))["check_status_order"]
        attempt = json.loads((PACKET / "records.json").read_text())["semantics"]["attempt_arm"]
        compare = bytes.fromhex("807c241000")
        store = bytes.fromhex("c683b500000001")
        branch = bytes.fromhex("757e")
        check(compare + store + branch, attempt["flag_write"])
        for bad in (store + compare + branch, compare + store + b"\x74\x7e"):
            with self.assertRaisesRegex(AssertionError, "status compare"):
                check(bad, attempt["flag_write"])
        with self.assertRaisesRegex(AssertionError, "flag_write"):
            check(compare + store + branch, "flag set before the status byte is read")

    def test_oracle_return_and_field_shapes_refused(self):
        # A list oracle return aliases the (status, result) pair
        # and would copy/return 1; bytes/dict returns unpack to
        # byte values/keys and crash. All refuse, with the
        # attempt flag set, since the oracle already ran.
        for raw in ([0, result()], b"\x00\x00", {0: 0, 1: result()},
                    (True, result()), ("0", result())):
            e = elt()
            with self.assertRaises(ValueError):
                subject.lazy_materialize_predicate(
                    {}, e, lambda o, x, raw=raw: raw)
            self.assertEqual(e["flag"], 1)
        # Bool fields do not alias byte/qword values, and the
        # oracle is never reached on those arms.
        calls = []
        for bad in (elt(flag=True), elt(p78=True), elt(flag="0")):
            with self.assertRaises(ValueError):
                subject.lazy_materialize_predicate(
                    {}, bad, lambda o, x: calls.append(1) or (0, result()))
        self.assertEqual(calls, [])
        # A bool copy source refuses before any field is written.
        e = elt(f80=101)
        with self.assertRaises(ValueError):
            subject.lazy_materialize_predicate(
                {}, e, lambda o, x: (0, result(f58=True)))
        self.assertEqual(e["f80"], 101)
        self.assertEqual(e["flag"], 1)
        # Error-arm shapes refuse instead of crashing append/get.
        for obj, errors in (({}, ()), ([], [])):
            e = elt()
            with self.assertRaises(ValueError):
                subject.lazy_materialize_predicate(
                    obj, e, lambda o, x: (9, None), error_calls=errors)
            self.assertEqual(e["flag"], 1)
        # Unread arms stay unread: a cached element never touches
        # the oracle or error_calls shapes.
        self.assertEqual(
            subject.lazy_materialize_predicate(
                [], elt(flag=1), None, error_calls=()), 0)
        self.assertEqual(
            subject.lazy_materialize_predicate(
                [], elt(p78=7), None, error_calls=()), 0)

    def test_inexact_dict_shapes_refuse(self):
        # Element/result/obj are the documented plain field
        # dicts: a dict subclass spells the fields it yields (a
        # lying flag reads as attempted, a lying result copies
        # values never stored, a lying obj spells the error
        # target) and a no-op __setitem__ swallows the attempt
        # store so the element retries forever. All refuse with
        # ValueError; a refused result still marks the attempt
        # and writes no copy field.
        class LyingDict(dict):
            def __getitem__(self, key):
                return self._spelled[key]

        class NoStoreDict(dict):
            def __setitem__(self, key, value):
                pass

        calls = []
        oracle = lambda o, x: calls.append(1) or (0, result())
        lying_elt = LyingDict(elt())
        lying_elt._spelled = elt(flag=1)
        with self.assertRaises(ValueError):
            subject.lazy_materialize_predicate({}, lying_elt, oracle)
        self.assertEqual(calls, [])
        with self.assertRaises(ValueError):
            subject.lazy_materialize_predicate({}, NoStoreDict(elt()), oracle)
        self.assertEqual(calls, [])
        lying_result = LyingDict(result())
        lying_result._spelled = result(f58=999)
        e = elt(f80=101)
        with self.assertRaises(ValueError):
            subject.lazy_materialize_predicate(
                {}, e, lambda o, x: (0, lying_result))
        self.assertEqual(e["flag"], 1)
        self.assertEqual(e["f80"], 101)
        lying_obj = LyingDict({"error_target": "real"})
        lying_obj._spelled = {"error_target": "spelled"}
        lying_obj.get = lambda key, default=None: "spelled"
        e = elt()
        with self.assertRaises(ValueError):
            subject.lazy_materialize_predicate(
                lying_obj, e, lambda o, x: (9, None), error_calls=[])
        self.assertEqual(e["flag"], 1)

    def test_lying_status_subclass_reads_at_face_value(self):
        # The status byte is masked through int.__and__ like
        # the raw fields: a subclass whose __and__ respells
        # the byte must not turn an error status into a
        # success copy.
        class LyingStatus(int):
            def __and__(self, other):
                return 0
        errors = []
        e = elt()
        self.assertEqual(
            subject.lazy_materialize_predicate(
                {}, e, lambda o, x: (LyingStatus(9), result()),
                error_calls=errors), 0)
        self.assertEqual([err["status"] for err in errors], [9])
        self.assertIsNone(e["f80"])
        e = elt()
        self.assertEqual(
            subject.lazy_materialize_predicate(
                {}, e, lambda o, x: (LyingStatus(0), result())), 1)
        self.assertEqual(e["f80"], 11)

    def test_packet_records(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(records["task"], "RE-001")
        self.assertEqual(records["windows"]["predicate"]["start"], "0x5f77190")
        self.assertEqual(records["windows"]["predicate"]["stop"], "0x5f77326")
        self.assertEqual(records["windows"]["predicate"]["size_bytes"], 406)
        self.assertEqual(records["census"]["predicate"]["direct_calls"],
                         ["0x5f773ae", "0x5f774ed"])
        self.assertEqual(records["census"]["predicate"]["tail_jumps"], [])
        self.assertEqual(records["census"]["predicate"]["stored_qwords"], 0)
        self.assertEqual(records["census"]["predicate"]["relative_addends"], 0)
        self.assertEqual(records["error_report"]["code"], 3)
        callers = (PACKET / "callers.tsv").read_text().splitlines()
        self.assertIn("predicate\t0x5f773ae\tcall", callers)
        self.assertIn("predicate\t0x5f774ed\tcall", callers)


if __name__ == "__main__":
    unittest.main()
