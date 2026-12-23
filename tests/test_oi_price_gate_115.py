import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_price_gate_115 as gate  # noqa: E402

FOLDER = ROOT / "research" / "work-items" / "RE-006-open-interest-gate-115"


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = gate.load_image()
        cls.harness = gate.Harness(cls.image)

    def run_case(self, case):
        return gate.compare_run(self.harness, case)


class BinaryTests(Fixture):
    def test_digest_is_checked_first(self):
        with self.assertRaises(gate.EvidenceError):
            gate.load_image(gate.BINARY, "0" * 64)

    def test_functions_are_whole_fdes(self):
        for start, _ in gate.GROUPS:
            begin, end = self.image.exact_fde(start)
            self.assertEqual(begin, start)
            self.assertGreater(end, begin)
        with self.assertRaises(gate.EvidenceError):
            self.image.exact_fde(gate.CHECK + 1)

    def test_text_templates(self):
        self.assertEqual(gate.template(self.image, gate.TEXT_ASSET), "Asset open interest exceeded cap asset={} kind={}, oi={}")
        self.assertEqual(gate.template(self.image, gate.TEXT_MISSING), "Missing price, keeping old {} price asset={} oracle_kind={}")
        self.assertTrue(gate.template(self.image, gate.TEXT_TOTAL).startswith("Total open interest exceeded 10x of total open interest cap"))

    def test_field_reads_and_floats(self):
        self.assertEqual(len(gate.read_fields(self.image)), len(gate.HOST_FIELDS))
        self.assertEqual(len(gate.read_floats(self.image)), len(gate.FLOAT_BYTES))

    def test_wrong_field_expectation_is_refused(self):
        original = gate.HOST_FIELDS
        try:
            gate.HOST_FIELDS = ((0x447ABAB, 0x37C, "wrong"),)
            with self.assertRaises(gate.EvidenceError):
                gate.read_fields(self.image)
        finally:
            gate.HOST_FIELDS = original

    def test_wrong_float_expectation_is_refused(self):
        original = gate.FLOAT_BYTES
        try:
            gate.FLOAT_BYTES = ((0x4593E0, 0.5, "wrong"),)
            with self.assertRaises(gate.EvidenceError):
                gate.read_floats(self.image)
        finally:
            gate.FLOAT_BYTES = original


class CheckTests(Fixture):
    def test_limit_edge(self):
        passing = gate.Case("pass", "check", gate.world(price=1, stored=gate.LIMIT_HIGH - 1, book=0))
        failing = gate.Case("fail", "check", gate.world(price=1, stored=gate.LIMIT_HIGH, book=0))
        self.assertIsNone(self.harness.run(passing)["out"])
        self.assertIsNotNone(self.harness.run(failing)["out"])
        self.assertEqual(self.run_case(passing), "")
        self.assertEqual(self.run_case(failing), "")

    def test_book_total_is_added(self):
        split = gate.Case("split", "check", gate.world(price=1, stored=gate.LIMIT_HIGH - 5, book=5))
        self.assertIsNotNone(self.harness.run(split)["out"])

    def test_negative_book_panics(self):
        answer = self.harness.run(gate.Case("neg", "check", gate.world(book=1 << 63)))
        self.assertEqual(answer["stop"][0], "unwrap")
        self.assertEqual(answer["stop"][1], gate.LOC_CHECK_UNWRAP)

    def test_second_record_needs_the_none_word(self):
        quiet = self.harness.run(gate.Case("q", "check", gate.world(price=1, stored=gate.LIMIT_LOW, book=0)))
        loud = self.harness.run(gate.Case("l", "check", gate.world(mode_min=True, price=1, stored=gate.LIMIT_LOW, book=0)))
        self.assertEqual([event for event in quiet["events"] if event[0] == "record"], [])
        self.assertEqual([event[:2] for event in loud["events"] if event[0] == "record"], [("record", 1)])


class RowTests(Fixture):
    def test_ring_and_tree_agree(self):
        sizes = gate.spread(12)
        for form in ("tree", "ring"):
            for key in sizes:
                case = gate.Case("k", "row", gate.world(asset=key, sizes=sizes, form=form, ring_extra=2, ring_head=5, books=None, price=1))
                self.assertEqual(self.run_case(case), "")

    def test_book_bound_panics_with_the_location(self):
        answer = self.harness.run(gate.Case("b", "row", gate.world(asset=4, books=[0, 0, 0, 0], price=1)))
        self.assertEqual(answer["stop"], ("bounds", 4, 4, gate.LOC_BOOK))

    def test_failing_row_pushes_two_texts(self):
        answer = self.harness.run(gate.Case("f", "row", gate.world(asset=2, sizes={2: gate.LIMIT_HIGH}, price=1)))
        self.assertFalse(answer["out"])
        self.assertEqual(len(answer["errors"]), 2)


class CorpusTests(Fixture):
    def test_curated_cases_match(self):
        bad = [line for line in (self.run_case(case) for case in gate.curated_cases()) if line]
        self.assertEqual(bad, [])

    def test_random_slice_matches(self):
        bad = [line for line in (self.run_case(case) for case in gate.random_cases(1500)) if line]
        self.assertEqual(bad, [])

    def test_random_cases_are_deterministic(self):
        first = [(case.label, sorted(case.world["sizes"].items())) for case in gate.random_cases(50)]
        second = [(case.label, sorted(case.world["sizes"].items())) for case in gate.random_cases(50)]
        self.assertEqual(first, second)


class NegativeControlTests(Fixture):
    def test_every_planted_wrong_rule_is_caught(self):
        cases = gate.curated_cases() + gate.random_cases(600)
        answers = [self.harness.run(case) for case in cases]
        rows = gate.spec_controls(cases, answers)
        self.assertEqual(len(rows), len(gate.SPEC_BUGS))
        self.assertEqual([row["control"] for row in rows if not row["detected"]], [])

    def test_damaged_bytes_change_the_result(self):
        cases = gate.curated_cases()
        for va, kind in ((0x447C6CB + 2, "immediate"), (0x447ABAB, "offset"), (0x3D98949, "immediate")):
            rows = gate.decode_range(self.image, *self.image.fde(va))
            row = [item for item in rows if item.va <= va < item.next][0]
            at = va - row.va
            self.harness.machine.patches = {row.va + at: self.image.blob[self.image.offset(row.va) + at] ^ 1}
            self.harness.machine.cache.clear()
            try:
                caught = any(self.run_case(case) for case in cases)
            finally:
                self.harness.machine.patches = {}
                self.harness.machine.cache.clear()
            self.assertTrue(caught, hex(va))

    def test_out_of_range_input_is_refused(self):
        rows = gate.range_controls(self.image)
        self.assertGreaterEqual(len(rows), 8)
        self.assertEqual([row["control"] for row in rows if not row["detected"]], [])

    def test_a_wrong_spec_would_fail_the_corpus(self):
        case = gate.Case("w", "check", gate.world(price=1, stored=gate.LIMIT_HIGH, book=0))
        found = self.harness.run(case)
        self.assertNotEqual(gate.compare_answers(case, found, gate.spec_run(case, "limit_inclusive")), "")


class EvidenceTests(Fixture):
    def test_committed_files_match_a_fresh_run(self):
        files = gate.render(gate.analyse(self.image))
        for name, text in files.items():
            self.assertEqual((FOLDER / name).read_text(encoding="ascii"), text, name)
        measure = json.loads(files["measure.json"])
        self.assertGreaterEqual(measure["cases"], 10000)
        self.assertGreaterEqual(measure["negative_controls"], 30)
        self.assertEqual(measure["negative_controls"], measure["negative_detected"])


class ExactHelperInputs(unittest.TestCase):
    def test_spec_helpers_refuse_bool_float_and_int_double(self):
        # A bool is an int subclass: signed(True) returned True itself,
        # wrapped(True) read the word 1, wire_asset(True) showed asset
        # True, and text_word(True)/map_words(True) spelled number and
        # unique count 1. Floats spelled native words too
        # (wire_asset(10000.0) returned 110000.0) or crashed raw in the
        # mask (signed(1.0)), and an int spelled the double in
        # saturating_int(1).
        for call in (lambda: gate.signed(True),
                     lambda: gate.signed(1.0),
                     lambda: gate.wrapped(True),
                     lambda: gate.wire_asset(True),
                     lambda: gate.wire_asset(10000.0),
                     lambda: gate.saturating_int(1),
                     lambda: gate.saturating_int(True),
                     lambda: gate.text_word(True),
                     lambda: gate.text_word(1.0),
                     lambda: gate.map_words(True),
                     lambda: gate.map_words(1.0)):
            with self.assertRaises(ValueError):
                call()

    def test_exact_helper_inputs_unchanged(self):
        self.assertEqual(gate.signed(1), 1)
        self.assertEqual(gate.signed(1 << 63), -(1 << 63))
        self.assertEqual(gate.wrapped((1 << 64) + 1), 1)
        self.assertEqual(gate.wire_asset(9999), 9999)
        self.assertEqual(gate.wire_asset(10000), 110000)
        self.assertEqual(gate.wire_asset(99899999), 99999999)
        self.assertEqual(gate.wire_asset(99900000), gate.MASK[4])
        self.assertEqual(gate.saturating_int(1.9), 1)
        self.assertEqual(gate.saturating_int(float("nan")), 0)
        self.assertEqual(gate.saturating_int(1e30), (1 << 63) - 1)
        self.assertEqual(gate.text_word(1),
                         (0x21, gate.TEXT_BASE + 0x10, 0x31))
        self.assertEqual(gate.map_words(1),
                         (gate.NONE_WORD, gate.MAP_HEADER, 1, 0xC011EC8))


class DeletedFieldControls(unittest.TestCase):
    def test_deleted_fields_refuse_before_mutating(self):
        # del memory.heap crashed reset() with AttributeError only
        # after the stack was already refilled.
        memory = gate.Memory(None)
        memory.stack[0] = 0
        del memory.heap
        with self.assertRaises(ValueError):
            memory.reset()
        self.assertEqual(memory.stack[0], 0)
        with self.assertRaises(ValueError):
            memory.write(gate.HEAP_BASE, 8, 1)
        memory = gate.Memory(None)
        memory.write(gate.HEAP_BASE, 8, 0x1122334455667788)
        self.assertEqual(memory.read(gate.HEAP_BASE, 8),
                         0x1122334455667788)

    def test_respelled_fields_refuse_before_mutating(self):
        # A str-subclass key hash-equal to a field name is not
        # that field: respelled fields refuse like deleted ones,
        # before any state moves; exact objects are unchanged.
        class _Resp(str):
            pass

        def _respell(obj, field):
            obj.__dict__[_Resp(field)] = obj.__dict__.pop(field)

        memory = gate.Memory(None)
        memory.stack[0] = 0
        _respell(memory, "heap")
        with self.assertRaises(ValueError):
            memory.reset()
        self.assertEqual(memory.stack[0], 0)
        with self.assertRaises(ValueError):
            memory.write(gate.HEAP_BASE, 8, 1)
        memory = gate.Memory(None)
        memory.write(gate.HEAP_BASE, 8, 0x1122334455667788)
        self.assertEqual(memory.read(gate.HEAP_BASE, 8),
                         0x1122334455667788)


class Surrogate0845Test(unittest.TestCase):
    def test_refuses_malformed_input_0845(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        class _Img:
            blob = b""
            mapped = []
        _evidence = {"_sites": [(1, 2, "call", 3, 4)],
                      "_results": [{"function": 1, "va": 2, "kind": "imm", "result": "killed", "by": "case"}],
                      "_lines": ["0\tlabel\tok"],
                      "_controls": [{"control": "c", "kind": "k", "detected": 1, "by": "case"}],
                      "_measure": {"cases": 1}, "cases": 1}
        with self.assertRaisesRegex(ValueError, "analyse"):
            gate.analyse('\ud800')
        with self.assertRaisesRegex(ValueError, "analyse"):
            gate.analyse(_Img(), full='\ud800')
        with self.assertRaisesRegex(ValueError, "analyse"):
            gate.analyse(_Img(), verbose='\ud800')
        with self.assertRaisesRegex(ValueError, "render"):
            gate.render('\ud800')
        with self.assertRaisesRegex(ValueError, "render"):
            gate.render(dict(_evidence, _lines=['\ud800']))
        with self.assertRaisesRegex(ValueError, "render"):
            gate.render(dict(_evidence, _results=['\ud800']))
        with self.assertRaisesRegex(ValueError, "render"):
            gate.render(dict(_evidence, note='\ud800'))
        with self.assertRaisesRegex(ValueError, "write_outputs"):
            gate.write_outputs('\ud800', {})
        with self.assertRaisesRegex(ValueError, "write_outputs"):
            gate.write_outputs('', {})
        with self.assertRaisesRegex(ValueError, "write_outputs"):
            gate.write_outputs('.', {'\ud800': 'x'})
        with self.assertRaisesRegex(ValueError, "write_outputs"):
            gate.write_outputs('.', {'a.txt': '\ud800'})
        with self.assertRaisesRegex(ValueError, "main"):
            gate.main(['\ud800'])
        with self.assertRaisesRegex(ValueError, "main"):
            gate.main(['--out', '\ud800'])
        with self.assertRaisesRegex(ValueError, "main"):
            gate.main('--out')
        with self.assertRaises(SystemExit) as _help:
            gate.main(['--help'])
        self.assertEqual(_help.exception.code, 0)
        _files = gate.render(_evidence)
        self.assertIn("evidence.json", _files)
        self.assertIn("label", _files["cases.tsv"])
        self.assertIsNone(gate.write_outputs('.', {}))
if __name__ == "__main__":
    unittest.main()
