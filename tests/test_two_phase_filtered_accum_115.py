"""Tests for the node #115 two-phase filtered accumulation model.

Runnable under plain python3 (pytest is not installed on this VM):
    python3 tests/test_two_phase_filtered_accum_115.py
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import two_phase_filtered_accum_115 as subject

PACKET = (
    Path(__file__).resolve().parents[1]
    / "research" / "work-items" / "RE-001-two-phase-filtered-accum-115"
)


def elt(f10=0, f80=0, f88=0, f90=0, f98=0):
    return {"f10": f10, "f80": f80, "f88": f88, "f90": f90,
            "f98": f98}


def run(groups, predicate=None, virtual=None):
    predicate = predicate or (lambda e: True)
    virtual = virtual or (lambda: subject.SENTINEL)
    return subject.scan(groups, predicate, virtual)


class TestAccumulatorLeaf(unittest.TestCase):
    def test_all_eight_updates(self):
        acc = subject.new_acc()
        subject.accumulate(acc, elt(f10=3, f80=10, f88=4, f90=7,
                                     f98=2))
        self.assertEqual(acc, {"f88": 3, "f90": 7, "f98": 2,
                               "fa0": 6, "fa8": 4, "fb0": 6,
                               "fb8": 4, "fc0": 1})

    def test_wrapping_subtraction(self):
        acc = subject.new_acc()
        acc["fa0"] = 5
        acc["fb0"] = 5
        subject.accumulate(acc, elt(f80=2, f88=9))
        wrap = (1 << 64) - 2
        self.assertEqual(acc["fa0"], wrap)
        self.assertEqual(acc["fb0"], wrap)
        self.assertEqual(acc["fa8"], 9)
        self.assertEqual(acc["fb8"], 9)

    def test_missing_field_is_guarded(self):
        acc = subject.new_acc()
        with self.assertRaises(ValueError):
            subject.accumulate(acc, {"f10": 1})


class TestScan(unittest.TestCase):
    def test_empty_count_runs_nothing(self):
        result = run([])
        self.assertEqual(result["phase2"], "not-run")
        self.assertEqual(result["log"]["predicate"], [])
        self.assertEqual(result["acc"], subject.new_acc())

    def test_predicate_false_never_accumulates_or_calls_virtual(self):
        seen = []
        result = run([[elt(f10=5), elt(f10=6)]],
                     predicate=lambda e: False,
                     virtual=lambda: seen.append(1) or 0)
        self.assertEqual(seen, [])
        self.assertEqual(result["acc"], subject.new_acc())
        # Phase 1 tests both elements, then phase 2 (f98 still 0)
        # tests both again in reverse; neither phase calls virtual.
        self.assertEqual(result["log"]["predicate"], [False] * 4)

    def test_phase2_reaccumulates_when_f98_stays_zero(self):
        # f98 == 0 throughout, so phase 2 runs the full reverse scan
        # and every match is accumulated a second time.
        groups = [[elt(f10=3, f88=1), elt(f10=4, f88=2)]]
        result = run(groups)
        self.assertEqual(result["phase2"], "complete")
        self.assertEqual(result["acc"]["f88"], 14)
        self.assertEqual(result["acc"]["fc0"], 4)
        self.assertEqual(len(result["log"]["accumulate"]), 4)

    def test_phase2_skipped_when_f98_nonzero(self):
        groups = [[elt(f10=3, f98=5)]]
        result = run(groups)
        self.assertEqual(result["phase2"], "skipped-f98-nonzero")
        self.assertEqual(result["acc"]["f98"], 5)
        self.assertEqual(result["acc"]["fc0"], 1)

    def test_phase2_stops_at_first_nonzero_f98_in_reverse(self):
        # Phase 1 caps at 20 matches before ever reaching the trailing
        # f98=7 element; phase 2 reverse-scans, hits that element
        # first, accumulates it, and stops at once without scanning
        # the 20 capped elements.
        groups = [[elt(f10=1)] * 20, [elt(f10=2, f98=7)]]
        result = run(groups, virtual=lambda: 7)
        self.assertEqual(result["phase2"], "stopped-at-nonzero-f98")
        self.assertEqual(result["acc"]["f98"], 7)
        self.assertEqual(result["acc"]["fc0"], 21)
        self.assertEqual(len(result["log"]["predicate"]), 21)

    def test_empty_groups_skipped_in_both_phases(self):
        groups = [[], [elt(f10=9)], []]
        result = run(groups)
        self.assertEqual(result["phase2"], "complete")
        self.assertEqual(result["acc"]["f88"], 18)
        self.assertEqual(result["acc"]["fc0"], 2)

    def test_nineteen_non_sentinel_do_not_cap(self):
        values = iter([1] * 19 + [subject.SENTINEL] * 40)
        groups = [[elt(f10=1)] * 19]
        result = run(groups, virtual=lambda: next(values))
        self.assertEqual(result["special"], 19)
        self.assertEqual(result["phase2"], "complete")

    def test_twentieth_non_sentinel_caps_phase1(self):
        # 25 matches, virtual returns non-sentinel every time: phase 1
        # stops after the 20th match, so the last 5 elements are never
        # phase-1 scanned; phase 2 then reverse-scans everything
        # (f98 stays 0) and accumulates all 25 once more.
        groups = [[elt(f10=1)] * 25]
        result = run(groups, virtual=lambda: 7)
        self.assertEqual(result["special"], 20)
        self.assertEqual(len(result["log"]["virtual"]), 20)
        self.assertEqual(result["acc"]["fc0"], 45)
        self.assertEqual(result["phase2"], "complete")

    def test_sentinel_does_not_count_toward_cap(self):
        values = iter([subject.SENTINEL] * 30 + [3] * 3)
        groups = [[elt(f10=1)] * 33]
        result = run(groups, virtual=lambda: next(values))
        self.assertEqual(result["special"], 3)
        self.assertEqual(result["phase2"], "complete")

    def test_cap_then_phase2_skipped_on_nonzero_f98(self):
        # Cap fires at the 20th match; that match carries f98=1, so
        # phase 2 is skipped at its entry gate.
        groups = [[elt(f10=1)] * 19 + [elt(f10=1, f98=1)]]
        result = run(groups, virtual=lambda: 7)
        self.assertEqual(result["special"], 20)
        self.assertEqual(result["phase2"], "skipped-f98-nonzero")
        self.assertEqual(result["acc"]["fc0"], 20)

    def test_packet_records(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(records["task"], "RE-001")
        self.assertEqual(records["windows"]["scan"]["start"], "0x5f77330")
        self.assertEqual(records["windows"]["leaf"]["start"], "0x5f6b590")
        self.assertEqual(records["sentinel"], "0x400000")
        self.assertEqual(records["special_cap"], 20)
        callers = (PACKET / "callers.tsv").read_text().splitlines()
        self.assertIn("scan\t0x5f88588\tcall", callers)
        self.assertIn("leaf\t0x5f773bd\tcall", callers)
        self.assertIn("leaf\t0x5f77508\tcall", callers)


class TestNativeWidthExactness(unittest.TestCase):
    def test_bool_leaf_field_refused_before_writes(self):
        acc = subject.new_acc()
        with self.assertRaises(ValueError):
            subject.accumulate(acc, elt(f10=1, f98=True))
        self.assertEqual(acc, subject.new_acc())

    def test_bool_virtual_result_refused(self):
        with self.assertRaises(ValueError):
            run([[elt()]], virtual=lambda: True)

    def test_wide_virtual_sentinel_wraps(self):
        result = run([[elt()]],
                     virtual=lambda: (1 << 64) + subject.SENTINEL)
        self.assertEqual(result["special"], 0)

    def test_inexact_shapes_and_oracles_refuse(self):
        # A dict or string group table walked keys or characters
        # into the predicate oracle and a generator crashed raw on
        # len(); a dict group iterated its keys as elements; a
        # string element passed the field-name membership test by
        # substring and crashed raw on the field read; a non-dict
        # accumulator crashed raw; non-callable oracles crashed raw
        # where the scan calls them. Inexact spellings refuse with
        # ValueError instead, while an empty table still runs
        # nothing and never touches the oracles.
        self.assertEqual(subject.scan([], 5, 5)["phase2"], "not-run")
        for bad in (
            lambda: run({0: [elt()]}),
            lambda: run("x"),
            lambda: run(g for g in [[elt()]]),
            lambda: run([{0: elt()}]),
            lambda: run(["x"]),
            lambda: run([["f10f80f88f90f98"]]),
            lambda: subject.accumulate([], elt()),
            lambda: subject.scan([[elt()]], 5, lambda: subject.SENTINEL),
            lambda: subject.scan([[elt()]], lambda e: True, 5),
        ):
            with self.assertRaises(ValueError):
                bad()


    def test_non_callable_virtual_refuses_before_accumulate(self):
        # A non-callable virtual_chain was only discovered after
        # accumulate had moved the counters, so the refusal left
        # a half-updated accumulator a retry would double-count.
        # The oracle is still untouched when nothing matches.
        acc = subject.new_acc()
        with self.assertRaises(ValueError):
            subject.scan([[elt(f10=1)]], lambda e: True, 5, acc)
        self.assertEqual(acc, subject.new_acc())
        result = subject.scan(
            [[elt(f10=1)]], lambda e: False, 5, subject.new_acc())
        self.assertEqual(result["phase2"], "complete")

    def test_exact_documented_key_sets(self):
        # Extra keys beside the documented element/accumulator
        # shapes refuse before any counter write; an element the
        # predicate rejects and an empty table's accumulator stay
        # unread.
        acc = subject.new_acc()
        bad_elt = elt(f10=1)
        bad_elt["extra"] = 1
        with self.assertRaises(ValueError):
            subject.accumulate(acc, bad_elt)
        self.assertEqual(acc, subject.new_acc())
        acc["extra"] = 1
        with self.assertRaises(ValueError):
            subject.accumulate(acc, elt(f10=1))
        self.assertEqual(acc["fc0"], 0)
        result = run([[bad_elt]], predicate=lambda e: False)
        self.assertEqual(result["phase2"], "complete")
        self.assertEqual(
            subject.scan([], 5, 5, acc={"extra": 1})["phase2"],
            "not-run")

    def test_scan_gate_validates_every_counter_qword(self):
        # When nothing accumulates, the phase-2 gate read only f98,
        # so a block whose other counters were bool/int-subclass
        # spellings -- or missing entirely -- was returned as
        # well-formed. Every counter is a qword, as accumulate()
        # reads them; an empty table's accumulator stays unread
        # (pinned above).
        class LyingCounter(int):
            pass

        for key, bad in (("f88", True), ("fc0", LyingCounter(0)),
                         ("fa0", 1.5)):
            acc = subject.new_acc()
            acc["f98"] = 1
            acc[key] = bad
            with self.assertRaises(ValueError):
                subject.scan([[elt()]], lambda e: False,
                             lambda: subject.SENTINEL, acc=acc)
        with self.assertRaises(KeyError):
            subject.scan([[elt()]], lambda e: False,
                         lambda: subject.SENTINEL, acc={"f98": 1})
        # Control: a well-formed nonzero-f98 block with no match
        # still skips phase 2 and is returned untouched.
        acc = subject.new_acc()
        acc["f98"] = 1
        result = subject.scan([[elt()]], lambda e: False,
                              lambda: subject.SENTINEL, acc=acc)
        self.assertEqual(result["phase2"], "skipped-f98-nonzero")
        self.assertEqual(result["acc"], acc)

    def test_predicate_low_byte_al_width_in_both_phases(self):
        # 0x5f773b3 and 0x5f774f2 test %al,%al: an integer return
        # with low byte 0 (0x100) is false; low byte 1 (0x101) is true.
        virtual_calls = []
        res_zero_al = run(
            [[elt(f10=7)]],
            predicate=lambda e: 0x100,
            virtual=lambda: virtual_calls.append(1) or subject.SENTINEL,
        )
        self.assertEqual(virtual_calls, [])
        self.assertEqual(res_zero_al["acc"]["f88"], 0)
        self.assertEqual(res_zero_al["acc"]["fc0"], 0)
        self.assertEqual(res_zero_al["log"]["predicate"], [False, False])

        res_nonzero_al = run(
            [[elt(f10=7)]],
            predicate=lambda e: 0x101,
            virtual=lambda: subject.SENTINEL,
        )
        self.assertEqual(res_nonzero_al["acc"]["f88"], 14)
        self.assertEqual(res_nonzero_al["acc"]["fc0"], 2)
        self.assertEqual(res_nonzero_al["log"]["predicate"], [True, True])

    def test_phase2_reloads_element_slot_after_predicate(self):
        # 0x5f774f6..0x5f77508 reloads groups[g_idx][e_idx] after
        # predicate() returns in phase 2, whereas phase 1 keeps the
        # element pointer in %r14 across predicate().
        orig = elt(f10=5)
        swapped = elt(f10=100, f98=1)
        groups = [[orig]]
        calls = [0]

        def pred(e):
            calls[0] += 1
            if calls[0] == 1:
                return False  # skip in phase 1
            groups[0][0] = swapped
            return True

        res = run(groups, predicate=pred)
        self.assertEqual(res["phase2"], "stopped-at-nonzero-f98")
        self.assertEqual(res["acc"]["f88"], 100)
        self.assertEqual(res["acc"]["f98"], 1)
        self.assertEqual(res["log"]["accumulate"], [swapped])


if __name__ == "__main__":
    unittest.main()
