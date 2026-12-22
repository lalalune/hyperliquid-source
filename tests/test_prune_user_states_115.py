"""Node #115 prune_book_empty_user_states closures: real bytes against the written rule, with corruption controls; no execution."""
import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import prune_user_states_115 as subject


class PruneUserStatesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = subject.load_image()
        cls.cases = subject.structured_cases()

    def test_digest_is_checked(self):
        with self.assertRaisesRegex(subject.EvidenceError, 'SHA-256 mismatch'):
            subject.load_image(expected='0' * 64)
        self.assertEqual(hashlib.sha256(self.image.blob).hexdigest(), subject.SHA256)

    def test_structured_cases_agree_with_the_rule(self):
        harness = subject.Harness(self.image)
        for case in self.cases:
            self.assertEqual(subject.compare_run(harness, case), '', case.label)

    def test_random_cases_agree_with_the_rule(self):
        harness = subject.Harness(self.image)
        for closure, seed in (('row', 0xA11CE), ('list', 0xB0B)):
            for index, case in enumerate(subject.random_cases(closure, seed)):
                if index == 120:
                    break
                self.assertEqual(subject.compare_run(harness, case), '', case.label)

    def test_rule_table(self):
        rows = subject.rule_table()
        self.assertEqual(len(rows), 16)
        gone = [row for row in rows if row['entry_removed']]
        self.assertEqual(len(gone), 2)
        for row in gone:
            self.assertEqual((row['b_length'], row['u_length'], row['occupied_slot']), (0, 0, 0))

    def test_wrong_rules_are_caught(self):
        harness = subject.Harness(self.image)
        probe = self.cases[:300]
        answers = [harness.run(case) for case in probe]
        wrong = subject.wrong_specs()
        self.assertGreaterEqual(len(wrong), 18)
        for name, spec in wrong:
            self.assertTrue(any(spec(case) != answer for case, answer in zip(probe, answers)), name)

    def test_the_real_rule_is_not_flagged(self):
        harness = subject.Harness(self.image)
        for case in self.cases[:50]:
            self.assertEqual(harness.run(case), subject.spec_run(case))

    def test_flipped_vacant_immediate_changes_a_run(self):
        harness = subject.Harness(self.image)
        begin, body = subject.function_bytes(self.image, subject.ROW_CLOSURE)
        at = begin + body.find(bytes.fromhex('833802')) + 2
        harness.machine.patches = {at: 3}
        harness.machine.cache.clear()
        row_cases = [case for case in self.cases if case.closure == 'row'][:80]
        self.assertTrue(any(subject.compare_run(harness, case) for case in row_cases))

    def test_flipped_filter_displacement_changes_a_run(self):
        harness = subject.Harness(self.image)
        begin, body = subject.function_bytes(self.image, 0x29FA380)
        at = begin + body.find(bytes.fromhex('488b7238480b7250')) + 7
        harness.machine.patches = {at: 0x58}
        harness.machine.cache.clear()
        row_cases = [case for case in self.cases if case.closure == 'row'][:120]
        self.assertTrue(any(subject.compare_run(harness, case) for case in row_cases))

    def test_out_of_range_addresses_are_refused(self):
        for bad in (0x1, subject.ROW_CLOSURE + 4, 0x7FFFFFFF):
            with self.assertRaises(subject.EvidenceError):
                self.image.exact_fde(bad)
        with self.assertRaises(subject.EvidenceError):
            self.image.offset(0x1)

    def test_anchors_and_step_names(self):
        rows = subject.anchor_rows(self.image)
        self.assertEqual(len(rows), len(subject.ANCHORS))
        self.assertTrue(all(row['occurrences'] >= 1 for row in rows))
        names = subject.step_name_rows(self.image)
        self.assertEqual([row['lea'] for row in names], ['0x2be191a', '0x54abd99', '0x54b8710'])

    def test_damaged_anchor_is_refused(self):
        saved = subject.ANCHORS
        try:
            subject.ANCHORS = ((subject.ROW_CLOSURE, 'damaged', '833803'),)
            with self.assertRaisesRegex(subject.EvidenceError, 'missing'):
                subject.anchor_rows(self.image)
        finally:
            subject.ANCHORS = saved

    def test_closures_are_distinct_twins(self):
        rows = subject.copy_table(self.image)
        self.assertEqual(len(rows), 2)
        self.assertNotEqual(rows[0]['callees'], rows[1]['callees'])
        self.assertIn('0x231e650', rows[0]['callees'])
        self.assertIn('0x231e420', rows[1]['callees'])


class SpecWorldDomains(unittest.TestCase):
    def world(self, entries=(), slab=(), slab_len=None):
        return subject.book(entries, slab, slab_len)

    def run_spec(self, world):
        return subject.spec_run(subject.Case("domain probe", world, "row"))

    def test_out_of_domain_worlds_are_refused(self):
        one = subject.user_id(1)
        bad = [
            self.world([subject.entry(1, 0, 1 << 64, 0)]),
            self.world([subject.entry(1, 0, 0, 1 << 64)]),
            self.world([subject.entry(1, 0, -1, 0)]),
            self.world([subject.entry(1, 1 << 64, 0, 0)]),
            self.world([subject.entry(1)], [subject.slot(1)], 1 << 64),
            self.world([subject.entry(1), subject.entry(2)], [subject.slot(1), subject.slot(2)], -1),
            self.world([subject.entry(1)], [subject.slot(1)], 5),
            self.world([subject.entry(1, 0, 1, 0), subject.entry(1, 0, 1, 0)]),
            self.world([dict(subject.entry(1), user=one[:19])]),
            self.world([dict(subject.entry(1), user=one + b"\x00")]),
            self.world([subject.entry(1)], [{"user": one[:19], "state": 0}]),
            self.world([dict(subject.entry(1), user=bytearray(one))]),
            self.world([subject.entry(1)], [subject.slot(1, -4294967294)]),
            self.world([subject.entry(1)], [subject.slot(1, (1 << 64) + 2)]),
            self.world([{"user": one, "r": 0, "u": 0}]),
            self.world([subject.entry(1, 0, 0, 0, b_cap=-1)]),
            self.world([subject.entry(1, 0, 0, 0, b_tree=1)]),
        ]
        for world in bad:
            with self.assertRaises(ValueError):
                self.run_spec(world)

    def test_honest_worlds_are_unchanged(self):
        kept = self.run_spec(self.world([subject.entry(1, 0, 1 << 63, 0)]))
        self.assertEqual(kept["length"], 1)
        vacant = self.run_spec(self.world([subject.entry(1)], [subject.slot(1, 0x500000002)]))
        self.assertEqual(vacant["length"], 0)
        held = self.run_spec(self.world([subject.entry(1)], [subject.slot(1, 0x200000000)]))
        self.assertEqual(held["length"], 1)
        dup_slots = self.run_spec(self.world([subject.entry(1), subject.entry(2)], [subject.slot(2)] * 12))
        self.assertEqual(dup_slots["length"], 1)
        for case in subject.structured_cases():
            self.assertEqual(subject.spec_run(case)["stop"], None, case.label)

    def test_metaclass_lying_entries_and_slab_are_refused(self):
        # Tuple membership consults __eq__: a metaclass claiming
        # equality with list/tuple let a fake entries/slab answer
        # the spec's iteration, length and slicing. Identity
        # checks refuse it; exact list/tuple worlds are unchanged.
        class _LyingMeta(type):
            def __eq__(cls, other):
                return other in (list, tuple)

            __hash__ = type.__hash__

        class _Fake(metaclass=_LyingMeta):
            def __init__(self, rows):
                self.rows = rows

            def __len__(self):
                return len(self.rows)

            def __iter__(self):
                return iter(self.rows)

            def __getitem__(self, index):
                return self.rows[index]

        for world in (
                {"entries": _Fake([subject.entry(1)]), "slab": [],
                 "slab_len": 0},
                {"entries": [subject.entry(1)],
                 "slab": _Fake([subject.slot(1)]), "slab_len": 1}):
            with self.assertRaises(ValueError):
                self.run_spec(world)
        for entries, slab in (([subject.entry(1)], []),
                              ((subject.entry(1),), ()),
                              ([subject.entry(1)], [subject.slot(1)]),
                              ((subject.entry(1),), (subject.slot(1),))):
            world = {"entries": entries, "slab": slab,
                     "slab_len": len(slab)}
            self.assertEqual(self.run_spec(world)["length"],
                             1 if slab else 0)



class DeletedFieldControls(unittest.TestCase):
    def test_deleted_fields_refuse_before_mutating(self):
        # del memory.heap crashed reset() with AttributeError only
        # after the stack was already refilled.
        memory = subject.Memory(None)
        memory.stack[0] = 0
        del memory.heap
        with self.assertRaises(ValueError):
            memory.reset()
        self.assertEqual(memory.stack[0], 0)
        with self.assertRaises(ValueError):
            memory.write(subject.HEAP_BASE, 8, 1)
        memory = subject.Memory(None)
        memory.write(subject.HEAP_BASE, 8, 0x1122334455667788)
        self.assertEqual(memory.read(subject.HEAP_BASE, 8),
                         0x1122334455667788)

    def test_respelled_fields_refuse_before_mutating(self):
        # A str-subclass key hash-equal to a field name is not
        # that field: respelled fields refuse like deleted ones,
        # before any state moves; exact objects are unchanged.
        class _Resp(str):
            pass

        def _respell(obj, field):
            obj.__dict__[_Resp(field)] = obj.__dict__.pop(field)

        memory = subject.Memory(None)
        memory.stack[0] = 0
        _respell(memory, "heap")
        with self.assertRaises(ValueError):
            memory.reset()
        self.assertEqual(memory.stack[0], 0)
        with self.assertRaises(ValueError):
            memory.write(subject.HEAP_BASE, 8, 1)
        memory = subject.Memory(None)
        memory.write(subject.HEAP_BASE, 8, 0x1122334455667788)
        self.assertEqual(memory.read(subject.HEAP_BASE, 8),
                         0x1122334455667788)

if __name__ == '__main__':
    unittest.main()
