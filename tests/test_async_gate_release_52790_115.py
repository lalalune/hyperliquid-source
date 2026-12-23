import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import async_gate_release_52790_115 as subject


class AsyncGateRelease52790Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = subject.produce()
        cls.body = bytes.fromhex(cls.record['body_hex'])

    def test_exact_target_scope_and_evidence(self):
        self.assertEqual(self.record, json.loads((subject.PACKET / 'records.json').read_text()))
        self.assertEqual(len(self.body), 126)
        self.assertEqual(self.record['native_instructions'], 38)
        self.assertEqual(self.record['panic_string']['text'],
                         'panic in a destructor during cleanup')
        self.assertEqual(self.record['resume']['symbol'], '_Unwind_Resume')
        self.assertFalse(self.record['gates_changed'])

    def test_census_matches_the_sibling_caller_set(self):
        census = self.record['census']
        self.assertEqual(len(census['direct_call_sites']), 12)
        self.assertEqual(census['direct_tail_jumps'], [])
        self.assertEqual(len(census['caller_fdes']), 10)
        self.assertEqual(census['stored_qwords'], [])
        self.assertEqual(census['relative_addends'], [])
        self.assertTrue(census['sibling']['same_caller_fde_set'])
        self.assertEqual(len(census['sibling']['direct_sites']), 10)

    def test_slots_resolve_to_the_destructor_pair(self):
        resolved = {entry['slot']: entry['resolved']
                    for entry in self.record['indirect_slots']}
        self.assertEqual(resolved[0x64dfdb8], 0x5ce86d0)
        self.assertEqual(resolved[0x64dfdc8], 0x5ce8da0)
        self.assertEqual(resolved[0x64df4c0], 0x1680cab)

    def test_wrong_target(self):
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            subject.produce(b'not node115')

    def mutate(self, pc, original, altered):
        original, altered = bytes.fromhex(original), bytes.fromhex(altered)
        offset = pc - subject.START
        self.assertEqual(self.body[offset:offset + len(original)], original)
        body = self.body[:offset] + altered + self.body[offset + len(original):]
        with self.assertRaisesRegex(ValueError, 'Gate instruction changed'):
            subject.check_body(body)

    def test_first_tag_offset_is_0x90(self):
        self.mutate(0x5a52794, '80bf9000000003', '80bf9100000003')

    def test_first_tag_value_is_three(self):
        self.mutate(0x5a52794, '80bf9000000003', '80bf9000000002')

    def test_second_tag_offset_is_0x88(self):
        self.mutate(0x5a5279d, '80bf8800000003', '80bf8900000003')

    def test_counter_field_offset_is_0x20(self):
        self.mutate(0x5a527a9, '4883c720', '4883c721')

    def test_flag_offset_is_0x18(self):
        self.mutate(0x5a527b0, '80781800', '80781900')

    def test_flag_zero_takes_the_second_destructor_path(self):
        self.mutate(0x5a527b4, '7419', '7519')

    def test_counter_release_is_a_locked_decrement(self):
        self.mutate(0x5a527b9, 'f048ff08', 'f048ff00')

    def test_nonzero_count_skips_the_destructor(self):
        self.mutate(0x5a527bd, '751f', '741f')

    def test_flag_nonzero_calls_through_the_first_slot(self):
        self.mutate(0x5a527bf, 'ff1503d6a800', 'ff1503d6a801')

    def test_tail_field_offset_is_0x28(self):
        self.mutate(0x5a527e1, '4883c728', '4883c729')

    def test_tail_release_target_is_0x5a52490(self):
        self.mutate(0x5a527ec, 'e99ffcffff', 'e99ffcfffe')

    def test_pad_releases_the_same_field_before_resume(self):
        self.mutate(0x5a527fb, 'e890fcffff', 'e88ffcffff')

    def test_truncated_body(self):
        with self.assertRaisesRegex(ValueError, 'Incomplete native decode'):
            subject.check_body(self.body[:-1])



class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        self.assertEqual(subject.canonical_export(b'a \nb\t'), b'a\nb\n')
        self.assertEqual(subject.canonical_export(b''), b'\n')
        for fn, args in ((subject.check_body, (Blob(b'\x90'),)),
                         (subject.check_body, (bytearray(b'\x90'),)),
                         (subject.check_window, (Blob(b'\x90'), 0x1000, 0x1000, 'r12')),
                         (subject.check_window, (b'\x90', True, 0x1000, 'r12')),
                         (subject.check_window, (b'\x90', 0x1000, Va(0x1000), 'r12')),
                         (subject.check_window, (b'\x90', 0x1000, 0x1000, Text('r12'))),
                         (subject.produce, (Blob(b'x'),)),
                         (subject.produce, (bytearray(b'x'),)),
                         (subject.canonical_export, (Blob(b'a \n'),)),
                         (subject.canonical_export, (bytearray(b'a \n'),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

    def test_caller_window_must_end_in_rdi_setup(self):
        # Synthetic windows at 0x1000: mov rdi, r12 is 4c89e7 and
        # each e8 call targets the gate at 0x5a52790. The exact
        # setup/call ending passes; an rdi overwrite, an
        # intervening instruction, or a trailing byte refuse,
        # since none of them ends in mov rdi, r12; call gate.
        good = bytes.fromhex('4c89e7' 'e88817a505')
        self.assertEqual(len(subject.check_window(good, 0x1000, 0x1003, 'r12')), 2)
        overwritten = bytes.fromhex('4c89e7' '4889df' 'e88517a505')
        intervening = bytes.fromhex('4c89e7' '90' 'e88717a505')
        for body, site in ((overwritten, 0x1006), (intervening, 0x1004)):
            with self.assertRaisesRegex(ValueError, 'lacks the rdi setup'):
                subject.check_window(body, 0x1000, site, 'r12')
        with self.assertRaisesRegex(ValueError, 'does not call the gate'):
            subject.check_window(good + b'\x90', 0x1000, 0x1003, 'r12')


class PinnedConstants0045Tests(unittest.TestCase):
    def test_pinned_constants_refused_0045(self):
        # A rebound SHA certified other bytes at the digest
        # gate; SIBLING/TAIL_RELEASE/RESUME_*/DTOR_SLOTS/
        # CLEANUP_SHIM*/PANIC_STRING* spelled the census,
        # slot resolutions and cleanup string at other
        # addresses/values; START/END spelled another FDE.
        saved = {name: getattr(subject, name) for name in (
            'SHA', 'START', 'END', 'SIBLING', 'TAIL_RELEASE',
            'RESUME_PLT', 'RESUME_SLOT', 'DTOR_SLOTS',
            'CLEANUP_SHIM_SLOT', 'CLEANUP_SHIM',
            'PANIC_STRING_VA', 'PANIC_STRING')}
        try:
            for field in saved:
                setattr(subject, field,
                        {} if field == 'DTOR_SLOTS' else
                        b'' if field == 'PANIC_STRING' else
                        '' if field == 'SHA' else 0)
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        subject.produce(b'not node115')
                finally:
                    setattr(subject, field, saved[field])
        finally:
            for name, value in saved.items():
                setattr(subject, name, value)
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            subject.produce(b'not node115')
        good = bytes.fromhex('4c89e7' 'e88817a505')
        self.assertEqual(
            len(subject.check_window(good, 0x1000, 0x1003, 'r12')), 2)


class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        cases = [('Cs', lambda: subject.check_body(b'')),
                 ('START', lambda: subject.check_body(b'')),
                 ('END', lambda: subject.check_body(b'')),
                 ('CS_ARCH_X86', lambda: subject.check_window(b'', 0, 0, 'r12')),
                 ('hashlib', lambda: subject.produce(b'')),
                 ('SHA', lambda: subject.produce(b'')),
                 ('sections', lambda: subject.produce(b'')),
                 ('CALLERS', lambda: subject.produce(b'')),
                 ('struct', lambda: subject.produce(b''))]
        for field, call in cases:
            saved = getattr(subject, field)
            delattr(subject, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    call()
            finally:
                setattr(subject, field, saved)

if __name__ == '__main__':
    unittest.main()
