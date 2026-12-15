# SPDX-License-Identifier: MIT
"""Static corruption controls and bounded wire projections for node #115."""
import contextlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1] / 'tools'
sys.path.insert(0, str(TOOLS))
import abci_res_variants115 as subject


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = bytearray(subject.TARGET.read_bytes())
        subject.verify_digest(cls.data)
        cls.image = subject.Image(cls.data)
        cls.table, cls.rows, cls.branches = subject.map_variants(cls.image)

    @contextlib.contextmanager
    def changed(self, va, replacement):
        offset = self.image.offset(va, len(replacement))
        old = self.data[offset:offset + len(replacement)]
        self.data[offset:offset + len(replacement)] = replacement
        try:
            yield
        finally:
            self.data[offset:offset + len(replacement)] = old

    def flip(self, va):
        return self.changed(va, bytes([self.image.read(va, 1)[0] ^ 1]))

    def test_all_fifteen_table_names_and_targets(self):
        expected = [
            ('order', 0x4e0d3c0), ('cancel', 0x4e0d4c0), ('createVault', 0x4e0dc50),
            ('liquidation', 0x4e0c0b0), ('twapOrder', 0x4e0c240), ('twapCancel', 0x4e0fb90),
            ('trailingStop', 0x4e0c7c0), ('createSubAccount', 0x4e0ef70),
            ('token', 0x4e0dd90), ('spot', 0x4e0dd90), ('validatorVote', 0x4e0f0d0),
            ('governanceProposal', 0x4e0fc50), ('setGlobal', 0x4e0fbf0),
            ('delayed', 0x4e0c110), ('default', None),
        ]
        self.assertEqual(self.table, 0x914e5c)
        self.assertEqual([(row['label'], row['payload_target_va']) for row in self.rows], expected)
        self.assertEqual([r['tag'] for r in self.rows], list(range(15)))
        self.assertEqual([r['container_count'] for r in self.rows], [2] * 14 + [1])
        self.assertEqual(len(self.branches), 90)

    def test_every_table_entry_rejects_corruption(self):
        for tag in range(15):
            with self.subTest(tag=tag), self.flip(self.table + 4 * tag):
                with self.assertRaises(ValueError):
                    subject.map_variants(self.image)

    def test_each_variant_label_is_bound_to_its_bytes(self):
        for row in self.rows:
            with self.subTest(tag=row['tag']), self.flip(row['label_va']):
                with self.assertRaises(ValueError):
                    subject.map_variants(self.image)

    def test_mutated_mode_condition_is_rejected(self):
        branch_va = self.branches[0]['va']
        self.assertEqual(self.image.read(branch_va, 2), b'\x0f\x84')
        with self.flip(branch_va + 1), self.assertRaises(ValueError):
            subject.map_variants(self.image)

    def test_each_selected_variant_branch_rejects_inversion(self):
        for row in self.branches:
            address = row['va'] + (1 if row['bytes'].startswith('0f') else 0)
            with self.subTest(tag=row['tag'], role=row['role']), self.flip(address):
                with self.assertRaises(ValueError):
                    subject.map_variants(self.image)

    def test_failure_destinations_reject_displacement_damage(self):
        for role in ('array_header_failure', 'type_key_failure', 'label_failure'):
            row = next(r for r in self.branches if r['tag'] == 0 and r['role'] == role)
            displacement = row['va'] + (2 if row['bytes'].startswith('0f') else 1)
            with self.subTest(role=role), self.flip(displacement):
                with self.assertRaises(ValueError):
                    subject.map_variants(self.image)

    def test_mutated_map_header_count_is_rejected(self):
        call = self.rows[0]['map_header_call_va']
        with self.flip(call - 4), self.assertRaises(ValueError):
            subject.map_variants(self.image)

    def test_mutated_payload_call_is_rejected(self):
        with self.flip(self.rows[0]['payload_call_va'] + 1), self.assertRaises(ValueError):
            subject.map_variants(self.image)

    def test_mutated_payload_projection_is_rejected(self):
        row = self.rows[0]
        call = row['payload_call_va']
        start = call - len(bytes.fromhex(row['payload_argument_bytes']))
        pos = self.image.read(start, call - start).index(b'\x49\x83\xc7\x08')
        with self.flip(start + pos + 3), self.assertRaises(ValueError):
            subject.map_variants(self.image)

    def test_mutated_type_literal_is_rejected(self):
        with self.flip(0x45a144), self.assertRaises(ValueError):
            subject.map_variants(self.image)

    def test_special_tag_branch_and_delayed_fields(self):
        edge = subject.extract_core(self.image)
        self.assertEqual((edge['kind'], edge['target']), ('jne', 0x59229ee))
        with self.flip(0x59229c2), self.assertRaises(ValueError):
            subject.extract_core(self.image)
        with self.flip(0x4e0c1ad), self.assertRaises(ValueError):
            subject.extract_core(self.image)

    def test_delayed_projection_and_broken_join(self):
        projection = subject.delayed_projection(self.image, self.rows)
        self.assertEqual((projection['delayed_until_offset'], projection['height_offset'],
                          projection['tx_index_offset']), (24, 8, 16))
        self.assertEqual(projection['field_order'], ['delayedUntil', 'id', 'height', 'tx_index'])
        with self.flip(0x4e0c1f0), self.assertRaises(ValueError):
            subject.delayed_projection(self.image, self.rows)

    def test_result_and_delayed_branches_reject_damage(self):
        selected = subject.extra_branches(self.image)
        self.assertEqual(len(selected), 94)
        for addr in (0x5922b63, 0x4e0c1e8, 0x4e0d8a7, 0x52a7d53,
                     0x518a2ef, 0x5301c71, 0x518908c):
            with self.subTest(address=hex(addr)), self.flip(addr + 1):
                with self.assertRaises(ValueError):
                    subject.extra_branches(self.image)

    def test_validator_growth_failure_result_and_corruption(self):
        facts = subject.failure_facts(self.image)
        self.assertEqual((facts['head'], facts['second_word'], facts['third_word']),
                         ('0x8000000000000000', 0, '0x2600000003'))
        self.assertEqual((facts['second_word_offset'], facts['third_word_offset']), (8, 16))
        with self.flip(0x4e0f19f), self.assertRaises(ValueError):
            subject.failure_facts(self.image)
        with self.flip(0x4e0f0e9), self.assertRaises(ValueError):
            subject.failure_facts(self.image)

    def test_status_paths_and_every_order_table_entry(self):
        facts, rows = subject.status_paths(self.image)
        self.assertEqual((facts['order_element_stride'], facts['cancel_element_stride']), (48, 24))
        self.assertEqual((facts['status_pointer_offset'], facts['status_count_offset']), (8, 16))
        self.assertEqual([r['text'] for r in rows],
                         ['filled', 'resting', 'waitingForFill', 'waitingForTrigger', 'error'])
        self.assertEqual(facts['cancel_sentinel'], '0x8000000000000000')
        self.assertEqual(facts['cancel_error_map_marker'], 0x81)
        for tag in range(5):
            with self.subTest(tag=tag), self.flip(0x91d214 + 4 * tag):
                with self.assertRaises(ValueError):
                    subject.status_paths(self.image)
        for row in rows:
            with self.subTest(label=row['text']), self.flip(row['literal_va']):
                with self.assertRaises(ValueError):
                    subject.status_paths(self.image)

    def test_status_paths_reject_stride_label_and_error_damage(self):
        for va in (0x52e33af, 0x52a7dad, 0x459590, 0x91f27c, 0x5301c42,
                   0x5301c60, 0x52e35b4, 0x52a7f85, 0x52a7c37):
            with self.subTest(address=hex(va)), self.flip(va):
                with self.assertRaises(ValueError):
                    subject.status_paths(self.image)

    def test_special_tag_branch_inversion_is_rejected(self):
        with self.flip(0x59229c3), self.assertRaises(ValueError):
            subject.extract_core(self.image)

    def test_formatter_widths_and_slot(self):
        result = subject.width_facts(self.image)
        self.assertEqual([(r['input_size'], r['buffer_size']) for r in result], [(20, 42), (20, 42), (32, 66)])
        self.assertEqual({r['slot_va'] for r in result}, {0x64e4d08})
        with self.flip(0x4e0fcba), self.assertRaises(ValueError):
            subject.width_facts(self.image)

    def test_elf_mappings_reject_outside_nobits_and_ambiguity(self):
        with self.assertRaises(ValueError):
            self.image.read(1 << 62, 1)
        with self.assertRaises(ValueError):
            self.image.offset(-1, 1)
        with self.assertRaises(ValueError):
            self.image.offset(0, 0)
        fake = subject.Image.__new__(subject.Image)
        fake.data = b'abcdefgh'
        sec = {'name': 'synthetic', 'type': 8, 'flags': 2, 'address': 0x100, 'size': 8, 'offset': 0}
        fake.sections = [sec]
        with self.assertRaises(ValueError):
            fake.read(0x100, 1)
        sec['type'] = 1
        fake.sections.append(dict(sec))
        with self.assertRaises(ValueError):
            fake.read(0x100, 1)
        fake.sections.pop()
        self.assertEqual(fake.read(0x100, 8), b'abcdefgh')
        with self.assertRaises(ValueError):
            fake.read(0x107, 2)

    def test_rejects_duplicate_or_truncated_relocation_section(self):
        fake = subject.Image.__new__(subject.Image)
        fake.data = self.data
        fake.sections = [dict(row) for row in self.image.sections]
        section = next(row for row in fake.sections if row['name'] == '.rela.dyn')
        fake.sections.append(dict(section))
        with self.assertRaises(ValueError):
            fake.unique_section('.rela.dyn')
        fake.sections.pop()
        section['size'] -= 1
        with self.assertRaises(ValueError):
            subject.location(fake, 0x64767a8, 0x3c1352f, 123, 37, 0x3c1353b, '4883f801')

    def test_location_cross_release_identity_and_corruption(self):
        loc = subject.location(self.image, 0x64767a8, 0x3c1352f, 123, 37, 0x3c1353b, '4883f801')
        self.assertEqual((loc['path_suffix'], loc['line'], loc['column']), ('l1/src/abci/state.rs', 123, 37))
        with self.flip(0x64767a8 + 16), self.assertRaises(ValueError):
            subject.location(self.image, 0x64767a8, 0x3c1352f, 123, 37, 0x3c1353b, '4883f801')
        with self.assertRaises(ValueError):
            subject.compare_historical(b'incorrect historical artifact')

    def test_selected_fde_extents_and_body_corruption(self):
        rows = subject.extract_functions(self.image)
        self.assertEqual(len(rows), 22)
        self.assertEqual(len({row['start_va'] for row in rows}), 22)
        with self.flip(0x4e0d7a0), self.assertRaises(ValueError):
            subject.extract_functions(self.image)

    def test_wrong_digest_rejected_before_writing(self):
        class FakeTarget:
            def read_bytes(self):
                return b'not the expected artifact'
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'evidence'
            with mock.patch.object(subject, 'TARGET', FakeTarget()), mock.patch.object(
                    sys, 'argv', ['extractor', '--out', str(output)]):
                with self.assertRaises(ValueError):
                    subject.main()
            self.assertFalse(output.exists())
        with self.flip(0x4d8fcd0), self.assertRaises(ValueError):
            subject.verify_digest(self.data)

    def test_relative_instruction_and_branch_bounds(self):
        with self.assertRaises(ValueError):
            subject.rel32(self.image, 0x4d8fcd0)
        with self.assertRaises(ValueError):
            subject.branch(self.image, 0x4d8fcd0)
        with self.assertRaises(ValueError):
            subject.branch(self.image, 1 << 62)


class SyntheticModelTests(unittest.TestCase):
    def test_order_waiting_and_cancel_statuses(self):
        self.assertEqual(subject.encode_subset(0, 0, ()), b'\x92\xa2ok\x92\xa5order\x91\x90')
        self.assertEqual(subject.encode_subset(0, 0, (2, 3)),
                         b'\x92\xa2ok\x92\xa5order\x91\x92\xaewaitingForFill\xb1waitingForTrigger')
        self.assertEqual(subject.encode_subset(0, 1, (None, b'bad')),
                         b'\x92\xa2ok\x92\xa6cancel\x91\x92\xa7success\x81\xa5error\xa3bad')
        self.assertEqual(subject.encode_subset(1, 1, (None,)),
                         b'\x82\xa6status\xa2ok\xa8response\x82\xa4type\xa6cancel'
                         b'\xa4data\x81\xa8statuses\x91\xa7success')
        for tag, value in ((0, (1,)), (0, (2,) * 16), (1, (False,)), (1, (b'x' * 256,))):
            with self.subTest(tag=tag, value=value), self.assertRaises(ValueError):
                subject.encode_subset(0, tag, value)

    def test_default_array_and_named_map(self):
        self.assertEqual(subject.encode_subset(0, 14), b'\x92\xa2ok\x91\xa7default')
        self.assertEqual(subject.encode_subset(1, 14),
                         b'\x82\xa6status\xa2ok\xa8response\x81\xa4type\xa7default')

    def test_error_array_and_named_map(self):
        self.assertEqual(subject.encode_subset(0, 15, b'bad'), b'\x92\xa3err\xa3bad')
        self.assertEqual(subject.encode_subset(1, 15, b'bad'),
                         b'\x82\xa6status\xa3err\xa8response\xa3bad')

    def test_error_string_marker_boundary(self):
        self.assertEqual(subject.encode_subset(0, 15, b'x' * 31), b'\x92\xa3err\xbf' + b'x' * 31)
        self.assertEqual(subject.encode_subset(0, 15, b'x' * 32), b'\x92\xa3err\xd9\x20' + b'x' * 32)
        with self.assertRaises(ValueError):
            subject.encode_subset(0, 15, b'x' * 256)

    def test_spot_and_token_unsigned_boundaries(self):
        self.assertEqual(subject.encode_subset(0, 9, 127), b'\x92\xa2ok\x92\xa4spot\x7f')
        self.assertEqual(subject.encode_subset(1, 8, 0),
                         b'\x82\xa6status\xa2ok\xa8response\x82\xa4type\xa5token\xa4data\x00')
        for value in (-1, 128, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                subject.encode_subset(0, 9, value)

    def test_validator_boolean_and_noncanonical_control(self):
        self.assertEqual(subject.encode_subset(0, 10, 0), b'\x92\xa2ok\x92\xadvalidatorVote\xc2')
        self.assertEqual(subject.encode_subset(0, 10, 1), b'\x92\xa2ok\x92\xadvalidatorVote\xc3')
        with self.assertRaises(ValueError):
            subject.encode_subset(0, 10, 2)

    def test_fixed_width_address_and_hash(self):
        payload = bytes(range(20))
        result = subject.encode_subset(0, 2, payload)
        self.assertEqual(result, b'\x92\xa2ok\x92\xabcreateVault\xd9\x2a0x' + payload.hex().encode())
        result = subject.encode_subset(0, 11, bytes(32))
        self.assertEqual(result, b'\x92\xa2ok\x92\xb2governanceProposal\xd9\x420x' + b'00' * 32)
        with self.assertRaises(ValueError):
            subject.encode_subset(0, 2, bytes(19))
        with self.assertRaises(ValueError):
            subject.encode_subset(0, 11, bytes(33))

    def test_delayed_complete_selected_value(self):
        self.assertEqual(subject.encode_subset(0, 13, (7, 8, 9)),
                         b'\x92\xa2ok\x92\xa7delayed\x92\x07\x92\x08\x09')
        self.assertEqual(subject.encode_subset(1, 13, (7, 8, 9)),
                         b'\x82\xa6status\xa2ok\xa8response\x82\xa4type\xa7delayed'
                         b'\xa4data\x82\xacdelayedUntil\x07\xa2id\x82\xa6height\x08\xa8tx_index\x09')
        for value in ((7, 8), (7, 8, 128), (7, 8, -1), [7, 8, 9]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                subject.encode_subset(1, 13, value)

    def test_model_rejects_unsupported_modes_and_variants(self):
        for mode in (-1, 2, True):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                subject.encode_subset(mode, 14)
        for tag in (-1, 4, 16, 255):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                subject.encode_subset(0, tag)
        with self.assertRaises(ValueError):
            subject.encode_subset(0, 14, 0)


import copy as _copy
import hashlib as _hashlib
import struct as _struct
from unittest import mock as _mock

def _sec(name, typ, flags, addr, off, size):
    return {'name': name, 'type': typ, 'flags': flags, 'address': addr, 'offset': off, 'size': size}

class _Img:
    def __init__(self, secs):
        self.secs = secs
        self.buf = bytearray(max(s['offset'] + s['size'] for s in secs))
    def off(self, va):
        for s in self.secs:
            if s['address'] <= va < s['address'] + s['size']:
                return s['offset'] + va - s['address']
        raise AssertionError(hex(va))
    def put(self, va, b):
        o = self.off(va)
        for i, x in enumerate(b):
            assert self.buf[o + i] in (0, x), (hex(va + i), self.buf[o + i], x)
            self.buf[o + i] = x
    def slice(self, va, n):
        o = self.off(va); return bytes(self.buf[o:o + n])
    def sha(self, va, n):
        return _hashlib.sha256(self.slice(va, n)).hexdigest()

def _build_variants(m):
    secs = [_sec('.rodata', 1, 2, 0x400000, 0, 0xC00000), _sec('.text', 1, 6, 0x4d00000, 0xC00000, 0xC50000),
            _sec('.data', 1, 3, 0x6400000, 0x1850000, 0x100000), _sec('.rela.dyn', 4, 2, 0x6600000, 0x1950000, 24),
            _sec('.hist', 1, 6, 0x3200000, 0x1950100, 0xB00000)]
    im = _Img(secs)
    lit_next = [0x460000]
    def alloc(b):
        va = lit_next[0]; im.put(va, b); lit_next[0] += (len(b) + 15) & ~15; return va
    def load(va, text):
        lit = alloc(text)
        im.put(va, b'\x48\x8d\x35' + _struct.pack('<i', lit - (va + 7)) + b'\xba' + _struct.pack('<I', len(text))
               + b'\x4c\x89\xf7' + b'\xe8' + _struct.pack('<i', m.STRING_WRITER - (va + 20)))
    def branch(va, kind, target, force6=False):
        op2 = b'\x74' if kind == 'je' else b'\x75'; op6 = b'\x0f\x84' if kind == 'je' else b'\x0f\x85'
        d8 = target - (va + 2)
        if not force6 and -128 <= d8 <= 127:
            im.put(va, op2 + _struct.pack('<b', d8)); return 2
        im.put(va, op6 + _struct.pack('<i', target - (va + 6))); return 6
    def header(va, target, count):
        im.put(va, b'\x48\x89\xe7\x4c\x89\xf6\xba' + _struct.pack('<I', count) + b'\xe8'
               + _struct.pack('<i', target - (va + 16)) + bytes.fromhex('488b04244883f802'))
    def rel32(va, target, op=b'\xe8'):
        im.put(va, op + _struct.pack('<i', target - (va + len(op) + 4)))
    # map_variants
    im.put(0x4d8fce4, bytes.fromhex('0fb606'))
    im.put(0x4d8fce7, b'\x48\x8d\x0d' + _struct.pack('<i', 0x914e5c - 0x4d8fcee))
    im.put(0x4d8fcee, bytes.fromhex('486304814801c8ffe0'))
    markers = {'address+8': b'\x49\x83\xc7\x08', 'address+1': b'\x49\xff\xc7', 'word+8': b'\x49\x8b\x57\x08', 'byte+1': b'\x45\x0f\xb6\x47\x01'}
    for tag, (entry, name, payload_site, payload_target, form) in enumerate(m.CASES):
        im.put(0x914e5c + 4 * tag, _struct.pack('<i', entry - 0x914e5c))
        count = 1 if payload_site is None else 2
        if payload_site is None:
            array_start, join = 0x4d90780, 0x4d9079e
        else:
            join = payload_site - 72; array_start = join - 30
        im.put(entry, b'\x41\x80\x7e\x0b\x00')
        branch(entry + 5, 'je', array_start, force6=True)
        header(entry + 11, m.MAP_HEADER, count)
        branch(entry + 35, 'je', join, force6=True)
        header(array_start, m.ARRAY_HEADER, count)
        branch(array_start + 24, 'jne', m.ARRAY_FAILURE[tag], force6=True)
        im.put(join, b'\x41\x80\x7e\x0b\x01')
        branch(join + 5, 'jne', join + 37)
        load(join + 7, b'type')
        im.put(join + 27, bytes.fromhex('4883f802'))
        branch(join + 31, 'jne', m.STRING_FAILURE[tag], force6=True)
        load(join + 37, name)
        im.put(join + 57, bytes.fromhex('4883f802'))
        branch(join + 61, 'jne', m.STRING_FAILURE[tag], force6=True)
        begin = join + 67
        if payload_site is None:
            im.put(begin, b'\x49\x83\xc7\x04')
        else:
            im.put(begin, markers[form]); rel32(payload_site, payload_target)
    # extract_core
    for va, h in [(0x59229c0,'803e0f'),(0x59229b6,'49bd0000000000000080'),(0x5922a83,'4d8b67104d8b7f18'),
            (0x5922ac8,'4983c504'),(0x5922b65,'4c892b'),(0x5922b7c,'4c892b4889430848895310'),
            (0x5922ba7,'488b44241848894310488b442408488903488b44241048894308'),(0x4d9075a,'4983c4044c392424752e4c8923'),
            (0x4e0f11a,'4080cdc2'),(0x4e0c1aa,'4d8b6710'),(0x4e0c1ea,'498b17498b4f08'),
            (0x4e0d858,'4889e74c89fe4c89e2'),(0x4e0d891,'4889e74c89fe4c89f2')]:
        im.put(va, bytes.fromhex(h))
    rel32(0x5922b55, m.VARIANT_FUNCTION); rel32(0x4e0c1da, 0x57d00b0); rel32(0x4e0c1f9, 0x4e0d7a0)
    rel32(0x4e0d861, 0x57d00b0); rel32(0x4e0d89a, 0x57d00b0)
    for va, text in [(0x5922a47,b'status'),(0x5922a65,b'err'),(0x5922a92,b'response'),(0x5922af5,b'status'),
            (0x5922b0f,b'ok'),(0x5922b30,b'response'),(0x4e0d7c9,b'id'),(0x4e0d83e,b'height'),(0x4e0d877,b'tx_index'),
            (0x4e0c1b5,b'delayedUntil'),(0x518a2f1,b'statuses'),(0x518a6a1,b'statuses'),(0x52a7c4f,b'success')]:
        load(va, text)
    # width_facts
    for role, ss, isite, ind, count, size in [('createVault',0x4e0dca8,0x4e0dcad,0x4e0dcb5,20,42),
            ('createSubAccount',0x4e0efc8,0x4e0efcd,0x4e0efd5,20,42),('governanceProposal',0x4e0fcb4,0x4e0fcb9,0x4e0fcc1,32,66)]:
        im.put(ss, b'\xbe' + _struct.pack('<I', size)); im.put(isite, b'\xb9' + _struct.pack('<I', count))
        rel32(ind, 0x64e4d08, b'\xff\x15')
    # status_paths
    rel32(0x4e0d3fc, 0x518a280, b'\xe9'); rel32(0x4e0d4fc, 0x518a630, b'\xe9')
    rel32(0x518a314, 0x52e32a0); rel32(0x518a6c4, 0x52a7b90); rel32(0x52e3399, 0x5188f20); rel32(0x52a7d93, 0x5301c00)
    for va, h in [(0x52e32b9,'4c8b7208488b5210'),(0x52a7ba9,'488b5a084c8b7a10'),(0x52e33ac,'4983c430'),
            (0x52a7daa,'4983c618'),(0x52a7d50,'4d392e'),(0x52a7c35,'49bd0000000000000080'),(0x52a7d8f,'41566a05'),
            (0x5301c3f,'c6043081'),(0x5301c58,'488b442458488b7008488b5010'),(0x52e35b4,'0f0b'),(0x52a7f85,'0f0b'),
            (0x5188f37,'0fb606'),(0x5188f41,'486304814801c8ffe0')]:
        im.put(va, bytes.fromhex(h))
    err_va = alloc(b'error')
    im.put(0x52a7d88, b'\x4c\x8d\x0d' + _struct.pack('<i', err_va - 0x52a7d8f))
    im.put(0x5188f3a, b'\x48\x8d\x0d' + _struct.pack('<i', 0x91d214 - 0x5188f41))
    for tag, (entry, site, name) in enumerate([(0x5188f4a,0x5188f7a,b'filled'),(0x518909e,0x51890c0,b'resting'),
            (0x518903a,0x5189044,b'waitingForFill'),(0x518906a,0x5189074,b'waitingForTrigger'),(0x5188fcb,0x5188ff6,b'error')]):
        im.put(0x91d214 + 4 * tag, _struct.pack('<i', entry - 0x91d214)); load(site, name)
    # failure_facts
    for va, h in [(0x4e0f0e7,'49bd0000000000000080'),(0x4e0f195,'48c7430800000000'),
            (0x4e0f19d,'48b80300000026000000'),(0x4e0f1a7,'488943104c892b')]:
        im.put(va, bytes.fromhex(h))
    # extra branches
    for tag, role, va, kind, target in m.EXTRA_BRANCHES:
        branch(va, kind, target)
    # location + data literal + rela
    im.put(0x472000, b'l1/src/abci/state.rs')
    im.put(0x64767a8 + 8, _struct.pack('<QII', 20, 123, 37))
    im.put(0x3c1352f, b'\x48\x8d\x15' + _struct.pack('<i', 0x64767a8 - 0x3c13536))
    im.put(0x3c1353b, bytes.fromhex('4883f801'))
    im.put(0x45a158, b'data')
    im.put(0x6600000, _struct.pack('<QQq', 0x64767a8, 8, 0x472000))
    data = bytes(im.buf)
    functions = tuple((r, a, b, im.sha(a, b - a)) for r, a, b, _ in m.FUNCTIONS)
    indices = [{'index': i, 'start': a, 'fde': 0x900000 + 0x40 * i, 'section': '.text', 'next_index_upper_bound': b}
               for i, (r, a, b, _) in enumerate(m.FUNCTIONS)]
    indices.append({'index': 99, 'start': 0x4d10000, 'fde': 0x900f00, 'section': '.text', 'next_index_upper_bound': 0x4d10100})
    fdes = [{'fde': 0x900000 + 0x40 * i, 'cie': 0x8ff000, 'start': a, 'end': b, 'lsda': 0x8fe000 if i % 3 == 0 else None}
            for i, (r, a, b, _) in enumerate(m.FUNCTIONS)]
    fdes.append({'fde': 0x900f00, 'cie': 0x8ff000, 'start': 0x4d10000, 'end': 0x4d10100, 'lsda': None})
    hist = _Img(secs); hist.buf = bytearray(im.buf)
    hist.put(0x56dfc00, _struct.pack('<QII', 20, 107, 37))
    hist.put(0x3273856, b'\x48\x8d\x0d' + _struct.pack('<i', 0x56dfbf8 - 0x327385d))
    hist.put(0x3273871, bytes.fromhex('4983fd02'))
    o = hist.off(0x6600000); hist.buf[o:o + 24] = _struct.pack('<QQq', 0x56dfbf8, 8, 0x472000)
    return {'data': data, 'secs': secs, 'indices': indices, 'fdes': fdes, 'functions': functions,
            'hist_data': bytes(hist.buf), 'img': im}



class ExactRecordTests(unittest.TestCase):
    """Malformed evidence records must be refused cleanly, never credited or leaked.

    Delegated ELF/FDE readers are stubbed with genuine-shaped records and the
    SHA-256 pins are set to the synthetic image, exactly as in the offline
    replica; the pre-existing suite needs the captured artifact.
    """

    @classmethod
    def setUpClass(cls):
        cls.g = _build_variants(subject)
        cls.data = cls.g['data']

    def _patched(self, **over):
        g = self.g
        sha = _hashlib.sha256(g['data']).hexdigest()
        stack = _mock.patch.multiple(
            subject, TARGET_SHA256=sha,
            HISTORICAL_SHA256=_hashlib.sha256(g['hist_data']).hexdigest(),
            FUNCTIONS=g['functions'],
            sections=lambda data: _copy.deepcopy(over.get('sections', g['secs'])),
            unwind_index=lambda data: over.get('unwind', (_copy.deepcopy(g['secs']), _copy.deepcopy(g['indices']))),
            eh_frame_records=lambda data, secs=None: over.get('eh', ({}, _copy.deepcopy(g['fdes']))))
        defaults = _mock.patch.object(subject.verify_digest, '__defaults__', (sha,))
        return _PatchedStack(stack, defaults)

    def test_genuine_records_still_pass(self):
        with self._patched():
            files = subject.render(self.data)
            import json
            summary = json.loads(files['summary.json'])
            self.assertEqual(summary['selected_fde_count'], 22)
            self.assertEqual(summary['table_entries_inspected'], 15)
            self.assertIsNotNone(subject.compare_historical(self.g['hist_data']))
            self.assertEqual(subject.encode_subset(0, 14), b'\x92\xa2ok\x91\xa7default')
            self.assertEqual(subject.hexify(0x10), '0x10')
            image = subject.Image(bytearray(self.data))
            self.assertEqual(len(subject.map_variants(image)[1]), 15)

    def test_malformed_image_and_sections_refused(self):
        secs = self.g['secs']
        with self._patched():
            with self.assertRaises(ValueError):
                subject.Image(None)
            with self.assertRaises(ValueError):
                subject.Image('x')
            image = subject.Image(self.data)
            with self.assertRaises(ValueError):
                subject.bytes_at(image, 0x4d8fce4, b'\x0f\xb6\x06')
            with self.assertRaises(ValueError):
                subject.rel32(image, 0x5922b55, b'')
            with self.assertRaises(ValueError):
                subject.rel32(image, 0x5922b55, bytearray(b'\xe8'))
            with self.assertRaises(ValueError):
                subject.bytes_at({}, 0x4d8fce4, '0fb606')
        with self._patched(sections=tuple(secs)):
            with self.assertRaises(ValueError):
                subject.Image(self.data).offset(0x460000, 4)
        with self._patched(sections=[dict(secs[0], flags='x')] + secs[1:]):
            with self.assertRaises(ValueError):
                subject.Image(self.data).offset(0x460000, 4)

    def test_malformed_records_refused(self):
        g, fdes, indices = self.g, self.g['fdes'], self.g['indices']
        with self._patched():
            image = subject.Image(self.data)
            with self.assertRaises(ValueError):
                subject.location(image, 0x64767a8, 0x3c1352f, 123.0, 37, 0x3c1353b, '4883f801')
            with self.assertRaises(ValueError):
                subject.expect_header(image, 0x4d8fcf7 + 11, subject.MAP_HEADER, 2.0)
            with self.assertRaises(ValueError):
                subject.expect_header(image, 0x4d8fd25 + 11, subject.MAP_HEADER, True)
            with self.assertRaises(ValueError):
                subject.delayed_projection(image, [])
            rows = subject.map_variants(image)[1]
            with self.assertRaises(ValueError):
                subject.delayed_projection(image, tuple(rows))
        with self._patched(fdes=None, eh=({}, [dict(fdes[0], start=float(fdes[0]['start']))] + fdes[1:])):
            with self.assertRaises(ValueError):
                subject.extract_functions(subject.Image(self.data))
        with self._patched(eh=({}, [{k: v for k, v in fdes[0].items() if k != 'lsda'}] + fdes[1:])):
            with self.assertRaises(ValueError):
                subject.extract_functions(subject.Image(self.data))
        with self._patched(unwind=(_copy.deepcopy(g['secs']),
                                   [{k: v for k, v in indices[0].items() if k != 'index'}] + indices[1:])):
            with self.assertRaises(ValueError):
                subject.extract_functions(subject.Image(self.data))

    def test_malformed_codecs_refused(self):
        class BSub(bytes):
            pass
        class TSub(tuple):
            pass
        with self._patched():
            with self.assertRaises(ValueError):
                subject.require(1, 'm')
            with self.assertRaises(ValueError):
                subject.hexify(True)
            with self.assertRaises(ValueError):
                subject.hexify(1.5)
            with self.assertRaises(ValueError):
                subject.tsv([['x']], ('a',))
            with self.assertRaises(ValueError):
                subject.tsv([{'a': 1}], 'ab')
            with self.assertRaises(ValueError):
                subject.tsv([{'a': 1.5}], ('a',))
            with self.assertRaises(ValueError):
                subject.encode_subset(0, 15, BSub(b'bad'))
            with self.assertRaises(ValueError):
                subject.encode_subset(0, 13, TSub((7, 8, 9)))

    def test_entrypoints_refused(self):
        with self._patched():
            with self.assertRaises(ValueError):
                subject.render('x')
            with self.assertRaises(ValueError):
                subject.verify_digest('x')
            with self.assertRaises(ValueError):
                subject.compare_historical('x')
        with self._patched(sections=tuple(self.g['secs'])):
            with self.assertRaises(ValueError):
                subject.render(self.data)
        with self.assertRaises(ValueError):
            subject.main([1])
        with self.assertRaises(ValueError):
            subject.main('--out')


class _PatchedStack:
    def __init__(self, *stacks):
        self.stacks = stacks
    def __enter__(self):
        for s in self.stacks:
            s.__enter__()
        return self
    def __exit__(self, *exc):
        for s in reversed(self.stacks):
            s.__exit__(*exc)
        return False


if __name__ == '__main__':
    unittest.main()
