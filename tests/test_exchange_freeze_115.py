"""Node115 exchange prelude order, dual-width cadence and closed evaluator."""
import hashlib
import struct
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import exchange_freeze_115 as subject


class PreludeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = subject.TARGET.read_bytes()
        if hashlib.sha256(data).hexdigest() != subject.SHA:
            raise ValueError('node115 identity')
        cls.image = subject.cpu.Image(data)

    def test_periodic_first_outer_handoff_and_repeated_target_gate(self):
        for lane in range(3):
            cadence = 0 if lane == 0 else 2
            self.assertEqual(subject.evaluate(self.image, lane, 2, 1, 10000, 9999, cadence)[0], 'R')
            self.assertEqual(subject.evaluate(self.image, lane, 0, 1, 10000, 9999, cadence)[0], 'X')
            self.assertEqual(subject.evaluate(self.image, lane, 2, 1, 10001, 10000, cadence)[0], 'X')
            self.assertEqual(subject.evaluate(self.image, lane, 2, None, 10000, None, 1)[0], 'R')

    def test_secondary_and_basic_preparation_and_both_division_widths(self):
        maximum = subject.cpu.U64
        self.assertEqual(subject.evaluate(self.image, 0, 0, 0, 1000, maximum, 0)[0], 'K')
        for lane in (1, 2):
            self.assertEqual(subject.evaluate(self.image, lane, 0, 0, 1000, maximum, 1000)[0], 'P\t0\t0')
            self.assertEqual(subject.evaluate(self.image, lane, 0, 0, 1 << 32, maximum, 1 << 32)[0], 'P\t0\t0')
            self.assertEqual(subject.evaluate(self.image, lane, 0, 0, 1, maximum, 1)[0], 'P\t0\t0')
            with self.assertRaisesRegex(ValueError, 'positive secondary cadence'):
                subject.evaluate(self.image, lane, 0, 0, 1, maximum, 0)

    def test_selected_ror_permutation_flags_and_domain(self):
        machine = subject.Machine(self.image)
        machine.flags = [True, True, False, True]
        self.assertEqual(machine.shift(1, 0x8000000000000001, 4, 64), 0x1800000000000000)
        self.assertEqual(machine.flags, [False, True, False, None])
        for count in (0, 1, 2, 5):
            with self.assertRaisesRegex(ValueError, 'selected ROR64 domain'):
                machine.shift(1, 1, count, 64)

    def test_supporting_label_bytes_and_selector_after_unclosed_helpers(self):
        data, image = self.image.data, self.image
        for freeze_lea, periodic_lea, selector in ((0x5a08003, 0x5a0800a, 0x5a08011),
                                                    (0x5a08863, 0x5a0886a, 0x5a08871)):
            for va, prefix, expected in ((freeze_lea, '488d05', b'freeze'),
                                         (periodic_lea, '488d15', b'periodic')):
                at = image.file_offset(va)
                raw = data[at:at+7]
                self.assertEqual(raw[:3].hex(), prefix)
                target = va + 7 + struct.unpack_from('<i', raw, 3)[0]
                self.assertEqual(data[image.file_offset(target):image.file_offset(target)+len(expected)], expected)
            at = image.file_offset(selector)
            self.assertEqual(data[at:at+7].hex(), '4584ed480f45d0')

    def test_readonly_context_and_helpers_are_closed(self):
        machine = subject.Machine(self.image); machine.case = subject.CASES[0]
        with self.assertRaisesRegex(ValueError, 'outside exchange prelude'):
            machine.store(subject.CTX + machine.case['tag'], 4, 1)
        with self.assertRaisesRegex(ValueError, 'outside exchange prelude'):
            machine.load(subject.CTX + 0x39c8, 8)
        with self.assertRaisesRegex(ValueError, 'helper execution forbidden'):
            machine.call(0)


class ExactFieldTests(unittest.TestCase):
    """Model fields are native words: outer/tag dwords, height/target
    qwords, an exact lane selector, and a positive qword cadence on
    the secondary lanes. Loose spellings must not spell a field."""

    def test_fields_read_at_native_width(self):
        u64 = subject.cpu.U64
        # Outer tag is a dword: 2 + 2**32 is the outer-tag handoff.
        self.assertEqual(subject.model(0, 2 + (1 << 32), 1, 10001, 10001, 0), 'R')
        # Freeze tag is a dword: 1 + 2**32 arms the past-target gate.
        self.assertEqual(subject.model(0, 0, 1 + (1 << 32), 10001, 10000, 0), 'X')
        # Height/target are qwords: wide spellings wrap.
        self.assertEqual(subject.model(0, 0, 0, (1 << 64) + 10000, 0, 0), 'P\t1\t0')
        self.assertEqual(subject.model(0, 0, 1, 10001, (1 << 64) + 10000, 0), 'X')
        self.assertEqual(subject.model(1, 0, 0, 1000, 0, u64), 'K')

    def test_loose_spellings_refuse(self):
        class LyingInt(int):
            def __mod__(self, other):
                return 0

        bad = [
            (True, 0, 0, 1000, 0, 1000),       # bool lane
            (3, 0, 0, 1000, 0, 1000),          # fabricated lane
            (0, 2.0, 1, 10000, 9999, 0),       # float outer tag
            (0, 0, True, 10001, 10000, 0),     # bool freeze tag
            (0, 0, 0, 10000.0, 0, 0),          # float height
            (0, 0, 0, LyingInt(10001), 0, 0),  # int subclass height
            (0, 0, 1, 10001, None, 0),         # armed gate, no target
            (1, 0, 0, 1000, 0, True),          # bool cadence
            (1, 0, 0, 1000, 0, 1000.0),        # float cadence
            (1, 0, 0, 1000, 0, (1 << 64) + 1000),  # cadence past qword
            (1, 0, 0, 1000, 0, 0),             # zero cadence
        ]
        for args in bad:
            with self.assertRaises(ValueError, msg=repr(args)):
                subject.model(*args)

    def test_unread_fields_stay_unread(self):
        # Lane 0 has no secondary cadence; a disarmed tag never
        # reads the freeze target.
        self.assertEqual(subject.model(0, 0, 0, 1000, 'unread', 'unread'), 'K')
        self.assertEqual(subject.model(0, 2, None, 10000, None, 1), 'R')


class PinnedCaseAndOperandTests(unittest.TestCase):
    """The lane cases are the pinned certificate table, and the
    evaluator helpers read exact native operands: tampering a case
    or spelling an operand loosely must not widen the prelude."""

    def test_cases_are_readonly(self):
        self.assertIsInstance(subject.CASES, tuple)
        with self.assertRaises(TypeError):
            subject.CASES[0]['tag'] = 0
        with self.assertRaises(TypeError):
            subject.CASES[0] = subject.CASES[1]

    def test_shift_bounds_and_put_refuse_loose_operands(self):
        machine = subject.Machine(self.image if hasattr(self, 'image')
                                  else subject.cpu.Image(
                                      subject.TARGET.read_bytes()))
        machine.case = subject.CASES[0]
        machine.flags = [True, True, False, True]
        self.assertEqual(
            machine.shift(1, 0x8000000000000001, 4, 64),
            0x1800000000000000)
        for args in ((True, 1, 3, 64), (1, True, 3, 64),
                     (1, 1, True, 64), (1, 1, 3, True),
                     (1, 1.0, 3, 64),
                     (1, None, 3, 64),
                     (1, 1.5, 3, 64),
                     (1, 1 << 64, 3, 64),
                     (1, -1, 3, 64)):
            with self.assertRaisesRegex(ValueError, 'ROR64 domain'):
                machine.shift(*args)
        machine.flags = [True]
        with self.assertRaisesRegex(ValueError, 'exact 4-list'):
            machine.shift(1, 1, 3, 64)
        machine.flags = [True, True, False, True]
        for args in ((True, 8), (subject.OUT, True),
                     (subject.OUT, 0), (subject.OUT, -8)):
            with self.assertRaisesRegex(ValueError, 'prelude fields'):
                machine.bounds(*args)
        with self.assertRaisesRegex(ValueError, 'prelude fields'):
            machine.bounds(subject.OUT, 8, write=1)
        machine.case = dict(subject.CASES[0])
        with self.assertRaisesRegex(ValueError, 'prelude fields'):
            machine.bounds(subject.OUT, 8)
        for args in ((machine, True, 1), (machine, subject.OUT, True),
                     (machine, subject.OUT, 1.0),
                     (machine, subject.OUT, 1 << 64),
                     (machine, subject.OUT, -1)):
            with self.assertRaisesRegex(ValueError, 'exact native word'):
                subject.put(*args)
        with self.assertRaisesRegex(ValueError, 'exact native word'):
            subject.put(machine, subject.OUT, 1, 3)


class MemoryOperandTests(unittest.TestCase):
    """Bounds/put operands were exact, but the memory layer was
    not: bool registers aliased r1, wide/bool store values
    truncated or aliased, and put/Machine accepted fakes."""

    def test_memory_spellings_are_exact(self):
        image = subject.cpu.Image(subject.TARGET.read_bytes())
        machine = subject.Machine(image); machine.case = subject.CASES[0]
        subject.put(machine, subject.OUT, 0x1122334455667788)
        self.assertEqual(machine.load(subject.OUT, 8), 0x1122334455667788)
        for fn in (lambda: machine.reload(True, subject.OUT, 8),
                   lambda: machine.reload('1', subject.OUT, 8),
                   lambda: machine.reload(16, subject.OUT, 8),
                   lambda: machine.spill(subject.OUT, True, 8),
                   lambda: machine.store(subject.OUT, 8, True),
                   lambda: machine.store(subject.OUT, 1, 0x1ff),
                   lambda: machine.store(subject.OUT, 8, 1.0),
                   lambda: subject.put(object(), subject.OUT, 1),
                   lambda: subject.Machine(object())):
            with self.assertRaises(ValueError):
                fn()
        machine.store(subject.OUT, 8, None)  # unknown stays allowed
        self.assertEqual(machine.mem, {})



def _pinned_constants_refused_1245():
    # CASES rebound moved lane extents, tag/extra offsets and
    # cold/sentinel/prepare/skip sites, SHA rebound moved the identity;
    # either name deleted passed unchecked.
    import exchange_freeze_115 as mod
    names = ('SHA', 'CASES')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.model(0, 2, None, 10000, None, 0)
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
        mod.CASES = ()
        try:
            refused()
        finally:
            mod.CASES = saved['CASES']
        del mod.SHA
        try:
            refused()
        finally:
            mod.SHA = saved['SHA']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.model(0, 2, None, 10000, None, 0) == 'R'
    assert mod.model(0, 0, 1, 10001, 10001, 0) == 'P\t1\t1'
    assert mod.model(0, 0, 0, 1000, (1 << 64) - 1, 0) == 'K'
    assert len(mod.CASES) == 3
    assert mod.CASES[0]['tag'] == 0x10e8
    assert mod.CASES[2]['extra'] == 0x4538


class PinnedConstantsRefused1245(unittest.TestCase):
    def test_pinned_constants_refused_1245(self):
        _pinned_constants_refused_1245()

if __name__ == '__main__':
    unittest.main()
