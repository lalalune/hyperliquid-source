from contextlib import contextmanager
from pathlib import Path
import struct
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import display_name_path_115 as evidence


class DisplayNameEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The fixture is required. A missing target is a failure, not a skip.
        cls.data = bytearray(evidence.TARGET.read_bytes())
        evidence.verify_digest(bytes(cls.data))
        cls.image = evidence.Image(cls.data)
        cls.frame_map = evidence.frames(cls.image)
        cls.relocs = evidence.relocations(cls.image)
        (cls.count, cls.ordinal, cls.bias, cls.names,
         cls.bases, cls.tables) = evidence.switch_tables(cls.image, cls.frame_map, cls.relocs)
        cls.values = evidence.facts(cls.image)

    @contextmanager
    def changed(self, offset, replacement):
        old = self.data[offset:offset + len(replacement)]
        self.data[offset:offset + len(replacement)] = replacement
        try:
            yield
        finally:
            self.data[offset:offset + len(replacement)] = old

    def test_target_digest_rejects_one_changed_byte(self):
        offset = self.image.offset(0x2392218)
        with self.changed(offset, bytes([self.data[offset] ^ 1])):
            with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
                evidence.verify_digest(bytes(self.data))
        evidence.verify_digest(bytes(self.data))

    def test_fde_and_independent_formatter_binding(self):
        self.assertEqual(self.count, 92)
        self.assertEqual(self.ordinal, 19)
        self.assertEqual(self.bias + self.ordinal, 0x99)
        self.assertEqual(self.names[self.ordinal][0][2], 'setDisplayName')
        self.assertEqual(self.tables['formatter'][19], 0x2bcb2d4)
        self.assertEqual(self.tables['dispatcher'][19], 0x2bdc64d)
        self.assertEqual((self.frame_map['dispatcher']['start'], self.frame_map['dispatcher']['end']),
                         (0x2bdbaa0, 0x2bdcb65))
        self.assertNotEqual(self.tables['dispatcher'][19], self.frame_map['dispatcher']['start'])
        self.assertEqual((self.frame_map['display_wrapper']['start'], self.frame_map['display_wrapper']['end']),
                         (0x2392200, 0x2392308))

    def test_direct_and_nested_routes_are_distinct(self):
        self.assertEqual(self.tables['router'][19], 0x2bdaf4c)
        self.assertEqual(self.tables['router'][52], 0x2bdb07a)
        self.assertEqual(self.names[52][0][2], 'multiSig')
        self.assertEqual(self.tables['formatter'][52], 0x2bcb7c7)
        self.assertEqual(evidence.branch(self.image, 0x2bdaf5c)[:2], ('call', 0x2c08600))
        self.assertEqual(evidence.branch(self.image, 0x2bdb08a)[:2], ('call', 0x2c12690))
        self.assertEqual(evidence.branch(self.image, 0x2c08a0d)[:2], ('call', 0x2c76380))
        self.assertEqual(self.values['direct_length_limit_exclusive'], 101)
        self.assertEqual(self.values['direct_length_error_word'], self.values['wrapper_length_error_word'])
        self.assertEqual(self.values['direct_prior_rejection_word'], self.values['prior_rejection_word'])

    def test_other_valid_router_arm_cannot_replace_display_arm(self):
        base = self.bases['router']
        offset = self.image.offset(base + 4 * self.ordinal, 4)
        replacement = struct.pack('<i', self.tables['router'][52] - base)
        with self.changed(offset, replacement):
            with self.assertRaisesRegex(ValueError, 'unexpected arm'):
                evidence.switch_tables(self.image, self.frame_map, self.relocs)

    def test_all_named_direct_and_indirect_edges(self):
        self.assertEqual(len(evidence.verify_edges(self.image, self.frame_map)), len(evidence.EDGES))
        rows = evidence.verify_indirects(self.image, self.frame_map, self.relocs)
        self.assertEqual(len(rows), len(evidence.INDIRECTS))
        self.assertEqual(self.relocs[0x64df9f8][3], 'bcmp')
        self.assertEqual(self.relocs[0x64dfb50][3], 'memcmp')
        evidence.verify_relocation_meanings(self.relocs, self.frame_map)

    def test_corrupted_opcode_fails_even_without_digest_check(self):
        offset = self.image.offset(0x2392218)
        with self.changed(offset, bytes([self.data[offset] ^ 1])):
            with self.assertRaisesRegex(ValueError, 'instruction window mismatch'):
                evidence.verify_windows(self.image)

    def test_wrong_call_opcode_is_not_a_call_edge(self):
        offset = self.image.offset(0x2bdc670)
        with self.changed(offset, b'\xe9'):
            with self.assertRaisesRegex(ValueError, 'branch mismatch'):
                evidence.verify_edges(self.image, self.frame_map)

    def test_outside_fde_switch_target_is_rejected(self):
        offset = self.image.offset(self.bases['dispatcher'] + 4 * self.ordinal, 4)
        with self.changed(offset, struct.pack('<i', 0)):
            with self.assertRaisesRegex(ValueError, 'outside its FDE'):
                evidence.switch_tables(self.image, self.frame_map, self.relocs)

    def test_wrong_in_fde_switch_target_is_rejected(self):
        base = self.bases['dispatcher']
        offset = self.image.offset(base + 4 * self.ordinal, 4)
        replacement = struct.pack('<i', self.tables['dispatcher'][20] - base)
        with self.changed(offset, replacement):
            with self.assertRaisesRegex(ValueError, 'unexpected arm'):
                evidence.switch_tables(self.image, self.frame_map, self.relocs)

    def test_corrupt_name_bytes_break_cross_table_agreement(self):
        offset = self.image.offset(self.names[19][0][0])
        with self.changed(offset, b'X'):
            with self.assertRaisesRegex(ValueError, 'variant names differ'):
                evidence.switch_tables(self.image, self.frame_map, self.relocs)

    def test_nobits_name_pointer_is_rejected(self):
        slot = evidence.NAME_TABLES[0] + 19 * 16
        record_off = self.relocs[slot][4]
        bss = next(s for s in self.image.sections if s['name'] == '.bss')
        self.assertEqual(bss['type'], 8)
        with self.changed(record_off + 16, struct.pack('<q', bss['address'])):
            corrupt = evidence.relocations(self.image)
            with self.assertRaisesRegex(ValueError, 'not uniquely file-backed'):
                evidence.name_at(self.image, corrupt, slot)

    def test_changed_relocation_cannot_claim_classifier(self):
        corrupt = dict(self.relocs)
        typ, symidx, addend, symbol, off = corrupt[0x64e7a78]
        corrupt[0x64e7a78] = (typ, symidx, addend + 1, symbol, off)
        with self.assertRaisesRegex(ValueError, 'unexpected relocation targets'):
            evidence.verify_relocation_meanings(corrupt, self.frame_map)

    def test_inconsistent_index_and_fde_are_rejected(self):
        from elf_index import unwind_index
        _, rows = unwind_index(self.data)
        selected = next(row for row in rows if row['start'] == 0x2392200)
        hdr = self.image.section('.eh_frame_hdr')
        offset = hdr['offset'] + 12 + selected['index'] * 8
        old = struct.unpack_from('<i', self.data, offset)[0]
        with self.changed(offset, struct.pack('<i', old + 1)):
            with self.assertRaisesRegex(ValueError, 'unique indexed FDE'):
                evidence.frames(self.image)

    def test_addresses_must_be_file_backed_and_within_one_section(self):
        bss = next(s for s in self.image.sections if s['name'] == '.bss')
        text = self.image.section('.text')
        for va, size in ((bss['address'], 1), (-1, 1),
                         (text['address'] + text['size'] - 1, 2)):
            with self.subTest(va=va, size=size):
                with self.assertRaises(ValueError):
                    self.image.offset(va, size)

    def test_selector_boundaries_and_lower_default(self):
        self.assertEqual(evidence.table_index(0, self.values, self.count), 20)
        self.assertEqual(evidence.table_index(133, self.values, self.count), 20)
        self.assertEqual(evidence.table_index(134, self.values, self.count), 0)
        self.assertEqual(evidence.table_index(153, self.values, self.count), 19)
        self.assertEqual(evidence.table_index(225, self.values, self.count), 91)
        # This is the evidence tool's own bound, not a claim about node behavior.
        with self.assertRaisesRegex(ValueError, 'outside the verified'):
            evidence.table_index(226, self.values, self.count)
        for bad in (-1, 2 ** 64, True):
            with self.subTest(tag=bad), self.assertRaises(ValueError):
                evidence.table_index(bad, self.values, self.count)

    def test_length_and_duplicate_branch_boundaries(self):
        cases = (
            (0, False, ('empty', 14, 418, 'erase')),
            (0, True, ('empty', 14, 418, 'erase')),
            (1, False, ('too_short', 15, 227, 'none')),
            (2, False, ('too_short', 15, 227, 'none')),
            (3, False, ('unique', 14, 418, 'upsert')),
            (3, True, ('duplicate', 15, 228, 'none')),
            (20, False, ('unique', 14, 418, 'upsert')),
            (20, True, ('duplicate', 15, 228, 'none')),
            (21, False, ('too_long', 15, 226, 'none')),
            (100, False, ('too_long', 15, 226, 'none')),
            (101, False, ('wrapper_limit', 15, 344, 'none')),
            (2 ** 64 - 1, False, ('wrapper_limit', 15, 344, 'none')),
        )
        for length, duplicate, expected in cases:
            with self.subTest(length=length, duplicate=duplicate):
                self.assertEqual(evidence.predict(length, duplicate, False, self.values), expected)

    def test_prior_rejection_precedes_length_and_mutation(self):
        for length in (0, 3, 101, 2 ** 64 - 1):
            with self.subTest(length=length):
                self.assertEqual(evidence.predict(length, True, True, self.values),
                                 ('prior_rejection', 15, 288, 'none'))

    def test_storage_transitions_and_invariant_failure_branches(self):
        self.assertEqual(self.values['key_bytes'], 20)
        self.assertEqual(self.values['compact_entry_stride'], 48)
        self.assertEqual(self.values['compact_to_tree_threshold'], 64)
        self.assertEqual(self.values['tree_storage_tag'], '0x8000000000000000')
        self.assertEqual(self.values['new_tree_node_bytes'], 496)
        self.assertEqual(self.values['tree_node_local_limit'], 11)
        self.assertEqual(evidence.branch(self.image, 0x2dc013b)[:2], ('je', 0x2dc01dd))
        self.assertEqual(evidence.branch(self.image, 0x26df2cf)[:2], ('jae', 0x26df34a))
        self.assertEqual(self.relocs[0x64df568][3], 'memmove')

    def test_corrupt_storage_conversion_threshold_fails_closed(self):
        offset = self.image.offset(0x2dc0133)
        with self.changed(offset, b'\x3f'):
            with self.assertRaisesRegex(ValueError, 'instruction window mismatch'):
                evidence.verify_windows(self.image)

    def test_branch_model_rejects_invalid_inputs(self):
        for length in (-1, 2 ** 64, True, 1.0):
            with self.subTest(length=length), self.assertRaises(ValueError):
                evidence.predict(length, False, False, self.values)
        with self.assertRaises(ValueError):
            evidence.predict(3, 1, False, self.values)

    def test_generated_evidence_matches_packet(self):
        packet = ROOT / 'research/work-items/RE-010-display-name-path-115'
        expected = {'functions.tsv', 'windows.tsv', 'edges.tsv', 'indirect-edges.tsv',
                    'relocations.tsv', 'switches.tsv', 'switch-tables.tsv', 'name-tables.tsv',
                    'branch-vectors.tsv', 'summary.json'}
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            summary = evidence.generate(bytes(self.data), out)
            self.assertEqual({path.name for path in out.iterdir()}, expected)
            self.assertEqual(summary['selected_tag'], 153)
            for name in sorted(expected):
                with self.subTest(name=name):
                    self.assertEqual((out / name).read_bytes(), (packet / name).read_bytes())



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
        class Real(float):
            pass
        class Frozen(frozenset):
            pass
        _vals = {'tag_bias': 10, 'tag_default_index': 0, 'success_outer_tag': 1,
                 'error_outer_tag': 2, 'prior_rejection_word': 3,
                 'wrapper_length_limit_exclusive': 100, 'wrapper_length_error_word': 4,
                 'success_word': 5, 'name_max_inclusive': 32, 'name_min_inclusive': 3,
                 'too_long_error_word': 6, 'too_short_error_word': 7,
                 'duplicate_error_word': 8}
        self.assertEqual(evidence.table_index(12, _vals, 5), 2)
        self.assertEqual(evidence.predict(0, False, False, _vals), ('empty', 1, 5, 'erase'))
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            evidence.verify_digest(b'x')
        import tempfile as _tf
        from pathlib import Path as _P
        with _tf.TemporaryDirectory() as _td:
            _p = _P(_td) / 'o.tsv'; evidence.write_tsv(_p, ['a'], [['b']])
            self.assertEqual(_p.read_text(), 'a\nb\n')
            class _SubPath(_P):
                pass
            for fn, args in ((evidence.verify_digest, (Blob(b'x'),)),
                             (evidence.verify_digest, (bytearray(b'x'),)),
                             (evidence.table_index, (12, Map(_vals), 5)),
                             (evidence.table_index, (12, _vals, True)),
                             (evidence.table_index, (12, _vals, Va(5))),
                             (evidence.predict, (0, False, False, Map(_vals))),
                             (evidence.write_tsv, (_SubPath(_p), ['a'], [['b']])),
                             (evidence.write_tsv, (_p, Keys(['a']), [['b']])),
                             (evidence.write_tsv, (_p, ['a'], Keys([['b']])))):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    fn(*args)


class ExactOffsetControls(unittest.TestCase):
    def test_exact_operands(self):
        class Blob(bytes):
            pass
        class Text(str):
            pass
        image = object.__new__(evidence.Image)
        image.data = bytes([0x48, 0x8B, 0x05, 1, 0, 0, 0] + [0] * 9)
        image.sections = [{'name': '.text', 'type': 1, 'flags': 4,
                           'address': 0, 'size': 16, 'offset': 0}]
        self.assertEqual(image.offset(2, 3), 2)
        self.assertEqual(image.offset(0, 1, executable=True), 0)
        self.assertEqual(image.section('.text')['address'], 0)
        self.assertEqual(evidence.rip_target(image, 0, b'\x48\x8b\x05'), 8)
        for fn, args, kwargs in (
                (image.offset, (True, 2), {}), (image.offset, (0, True), {}),
                (image.offset, (0, 1), {'executable': 1}),
                (image.section, (Text('.text'),), {}),
                (evidence.rip_target, (image, 0, bytearray(b'\x48\x8b\x05')), {}),
                (evidence.rip_target, (image, 0, Blob(b'\x48\x8b\x05')), {})):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args, **kwargs)


class Surrogate1045Test(unittest.TestCase):
    def test_refuses_malformed_input_1045(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(ValueError, "generate"):
            evidence.generate(b'', evidence.Path('\ud800'))
        with self.assertRaisesRegex(ValueError, "generate"):
            evidence.generate(b'', '')
        with self.assertRaisesRegex(ValueError, "generate"):
            evidence.generate(b'', '\ud800')
        with self.assertRaisesRegex(ValueError, "main"):
            evidence.main(['\ud800'])
        with self.assertRaisesRegex(ValueError, "main"):
            evidence.main(['--out', '\ud800'])
        with self.assertRaisesRegex(ValueError, "main"):
            evidence.main('--out')
        with self.assertRaises(SystemExit) as _help:
            evidence.main(['--help'])
        self.assertEqual(_help.exception.code, 0)
        # An empty capture is exact bytes, so the digest check refuses it.
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            evidence.generate(b'', evidence.Path('out'))
        for data in ('\ud800', bytearray(), None):
            with self.assertRaisesRegex(ValueError, "exact bytes"):
                evidence.generate(data, evidence.Path('out'))


class PinnedConstants0745Test(unittest.TestCase):
    def test_pinned_constants_refused_0745(self):
        # DIGEST rebound to another image hash made verify_digest accept
        # that image and spelled the rebound digest in the evidence;
        # empty WINDOWS skipped every hashed-window check and empty
        # EDGES/INDIRECTS every edge check, so a patched image generated
        # clean; FUNCTIONS/SWITCHES/NAME_TABLES/SLOTS rebound framed
        # other routines or read other tables and slots. The names could
        # be rebound or deleted unchecked.
        pass  # tables are plain tuples here
        names = ('DIGEST', 'FUNCTIONS', 'WINDOWS', 'EDGES', 'SWITCHES',
                 'NAME_TABLES', 'SLOTS', 'INDIRECTS')
        saved = {name: getattr(evidence, name) for name in names}
        try:
            for field in names:
                setattr(evidence, field, object())
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        evidence.generate(b'', evidence.Path('out'))
                finally:
                    setattr(evidence, field, saved[field])
            evidence.WINDOWS = ()
            try:
                with self.assertRaisesRegex(
                        ValueError, 'not the pinned value'):
                    evidence.generate(b'', evidence.Path('out'))
            finally:
                evidence.WINDOWS = saved['WINDOWS']
            del evidence.DIGEST
            try:
                with self.assertRaisesRegex(
                        ValueError, 'not the pinned value'):
                    evidence.generate(b'', evidence.Path('out'))
            finally:
                evidence.DIGEST = saved['DIGEST']
        finally:
            for name, value in saved.items():
                setattr(evidence, name, value)
        self.assertEqual(
            evidence.DIGEST,
            'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        self.assertEqual(evidence.NAME_TABLES,
                         (0x644cc40, 0x6467f98, 0x649bac8))
        self.assertEqual(evidence.FUNCTIONS[0],
                         ('action_router', 0x2bda7c0))


if __name__ == '__main__':
    unittest.main()
