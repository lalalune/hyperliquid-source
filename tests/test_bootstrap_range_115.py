"""Node115-specific entry/range regression and closed evaluation boundaries."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import bootstrap_range_115 as subject

PACKET = subject.ROOT / 'research/work-items/RE-014-bootstrap-range-rust-115'


class RangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        blob = subject.TARGET.read_bytes()
        if len(blob) != 105896032 or hashlib.sha256(blob).hexdigest() != subject.SHA:
            raise ValueError('node115 target identity')
        cls.image = subject.cpu.Image(blob)

    def test_span_and_borrow_boundaries(self):
        for lower, target, expected in [(0, 30000, 'W\t0\t99'), (0, 30001, 'S'),
                                        (1, 30001, 'W\t1\t100'), (100, 50, 'R')]:
            self.assertEqual(subject.evaluate(self.image, lower, target)[0], expected)

    def test_inclusive_equality_and_saturation_are_fresh115_semantics(self):
        maximum = subject.cpu.U64
        for lower, target, expected in [(0, 0, 'W\t0\t0'), (0, 100, 'W\t0\t99'),
                                        (maximum - 98, maximum, f'W\t{maximum-98}\t{maximum}'),
                                        (maximum, maximum, f'W\t{maximum}\t{maximum}')]:
            self.assertEqual(subject.evaluate(self.image, lower, target)[0], expected)

    def test_model_reads_inputs_at_qword_width(self):
        maximum = subject.cpu.U64
        for lower, target, expected in [(1 << 64, 1 << 64, 'W\t0\t0'),
                                        (0, 1 << 64, 'W\t0\t0'),
                                        (-1, -1, f'W\t{maximum}\t{maximum}'),
                                        (maximum + 1, 30001, 'S')]:
            self.assertEqual(subject.model(lower, target), expected)
        for bad in [True, 1.5, '0']:
            with self.assertRaisesRegex(ValueError, 'qword'):
                subject.model(bad, 0)

    def test_model_refuses_int_subclass_qwords(self):
        class Alias(int):
            def __new__(cls, spelled, reported):
                obj = int.__new__(cls, spelled)
                obj.reported = reported
                return obj
            def __and__(self, other):
                return self.reported
        # A lower spelled 0 reporting 40000 would flip W to R/S, and a
        # target spelled 0 reporting 40000 would flip W to S.
        for lower, target in [(Alias(0, 40000), 0), (0, Alias(0, 40000)),
                              (Alias(0, 0), 0), (0, Alias(0, 0))]:
            with self.assertRaisesRegex(ValueError, 'qword'):
                subject.model(lower, target)

    def test_unqualified_memory_and_helpers_fail_closed(self):
        m = subject.Machine(self.image)
        for address, write in [(subject.STATE, False), (subject.LOW, True),
                               (subject.cpu.STACK, True)]:
            with self.assertRaisesRegex(ValueError, 'unqualified'):
                m.bounds(address, 8, write)
        with self.assertRaisesRegex(ValueError, 'no bootstrap115 helper'):
            m.call(0)

    def test_exact_image_address_size_and_value_spellings_rejected(self):
        class FakeImage(subject.cpu.Image):
            pass
        with self.assertRaisesRegex(ValueError, 'image'):
            subject.Machine(FakeImage.__new__(FakeImage))
        with self.assertRaisesRegex(ValueError, 'image'):
            subject.evaluate(object(), 0, 0)
        m = subject.Machine(self.image)
        # Bool/float sizes aliased a 1-byte access, a negative size
        # qualified past the LOW role end, and a truthy write flag
        # silently dropped the read-only role.
        for args in [(subject.LOW, True), (subject.LOW, 1.0),
                     (subject.LOW + 16, -8), (float(subject.LOW), 8),
                     (subject.LOW, 8, 1), (subject.LOW, 8, 'yes'),
                     (subject.STATE + 0x288, 8, 1)]:
            with self.assertRaisesRegex(ValueError, 'unqualified'):
                m.bounds(*args)
        m.bounds(subject.LOW, 8)
        m.bounds(subject.LOW, 8, False)
        for bad_reg in [True, 1.0, -1, 16]:
            with self.assertRaisesRegex(ValueError, 'register'):
                m.reload(bad_reg, subject.LOW, 8)
            with self.assertRaisesRegex(ValueError, 'register'):
                m.spill(subject.STATE + 0x288, bad_reg, 8)
        with self.assertRaisesRegex(ValueError, 'store value'):
            m.store(subject.STATE + 0x288, 8, True)
        m.store(subject.STATE + 0x288, 8, 1)
        m.store(subject.STATE + 0x288, 8, None)
        with self.assertRaisesRegex(ValueError, 'qword'):
            subject.put(m, subject.LOW, True)
        with self.assertRaisesRegex(ValueError, 'put target'):
            subject.put(object(), subject.LOW, 1)
        subject.put(m, subject.LOW, (1 << 64) + 1)
        self.assertEqual(m.load(subject.LOW, 8), 1)

    def test_before_rust_freeze_keeps_historical_logic_disclosure(self):
        freeze = json.loads((PACKET / 'FREEZE.json').read_text())
        self.assertEqual(freeze['target_sha256'], subject.SHA)
        self.assertEqual(freeze['rows'], 53038)
        self.assertFalse(freeze['node115_production_source_exists'])
        self.assertTrue(freeze['retired94_logic_preexisted'])
        record = json.loads((PACKET / 'native-context.json').read_text())
        lo, hi = (int(record['owner'][field], 16) for field in ('start', 'end'))
        self.assertEqual(self.image.fde_of(0x5a88391), (lo, hi))
        raw = self.image.data[self.image.file_offset(lo):self.image.file_offset(hi)]
        self.assertEqual(hashlib.sha256(raw).hexdigest(), record['owner']['sha256'])
        controls = json.loads((PACKET / 'native-controls.json').read_text())
        self.assertEqual(len(controls), 5)
        for control in controls:
            self.assertNotEqual(control['before'], control['after'])
            self.assertTrue(control['full_body_binding_rejects'])


class NeedExactTests(unittest.TestCase):
    def test_need_requires_exact_bool_and_str(self):
        import bootstrap_range_115_rust as rust
        for condition in (1, 0, 'false', '', None, [1]):
            with self.assertRaisesRegex(TypeError, 'exact bool condition and str message'):
                rust.need(condition, 'checked fact')
        for message in (123, None, b'x'):
            with self.assertRaisesRegex(TypeError, 'exact bool condition and str message'):
                rust.need(True, message)
        rust.need(True, 'checked fact')
        with self.assertRaisesRegex(ValueError, 'checked fact'):
            rust.need(False, 'checked fact')


class PinnedConstants2145Tests(unittest.TestCase):
    def test_tampered_pinned_constants_refused_2145(self):
        # A rebound SHA spelled another binary as the node
        # #115 target beside the range verdict; LOW aliased
        # onto STATE so the lower word overwrote the state
        # role. Pins are checked before the image is read.
        saved = (subject.SHA, subject.LOW, subject.TARGET_WORD)
        fields = ('SHA', 'LOW', 'TARGET_WORD')
        try:
            for field, bad, call in (
                    ('SHA', '0' * 64, lambda: subject.model(0, 0)),
                    ('LOW', subject.STATE,
                     lambda: subject.evaluate(object(), 0, 0)),
                    ('TARGET_WORD', subject.LOW,
                     lambda: subject.evaluate(object(), 0, 0))):
                setattr(subject, field, bad)
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        call()
                finally:
                    setattr(subject, field,
                            saved[fields.index(field)])
        finally:
            subject.SHA, subject.LOW, subject.TARGET_WORD = saved
        self.assertEqual(subject.model(0, 0), 'W\t0\t0')
        self.assertEqual(subject.model(0, 30001), 'S')

if __name__ == '__main__':
    unittest.main()
