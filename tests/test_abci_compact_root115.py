"""Target-grounded and corruption controls for the selected ABCI result path."""
import csv
import io
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import abci_compact_root115 as subject


class CompactRootEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        subject.verify_digest(cls.data)
        cls.secs = subject.sections(cls.data)
        cls.outputs = subject.generate(cls.data)

    def read(self, address, length):
        return subject.read_va(self.data, self.secs, address, length, True)

    def patched(self, address, replacement):
        def read(start, length):
            result = bytearray(self.read(start, length))
            for i, byte in enumerate(replacement):
                if start <= address + i < start + length:
                    result[address + i - start] = byte
            return bytes(result)
        return read

    @staticmethod
    def rows(data):
        return list(csv.DictReader(io.StringIO(data.decode('ascii')), delimiter='\t'))

    def test_target_digest_and_mutation(self):
        subject.verify_digest(self.data)
        altered = bytearray(self.data)
        altered[128] ^= 1
        # Exact bytes, so the hash comparison (not the type guard)
        # is what rejects the one-bit mutation.
        with self.assertRaises(ValueError):
            subject.verify_digest(bytes(altered))

    def test_verify_digest_requires_exact_data_and_expected(self):
        class FakeBytes(bytes):
            pass
        class FakeStr(str):
            pass
        digest = ('ba7816bf8f01cfea414140de5dae2223'
                  'b00361a396177a9cb410ff61f20015ad')
        subject.verify_digest(b'abc', digest)
        for bad in (bytearray(b'abc'), FakeBytes(b'abc'),
                    memoryview(b'abc')):
            with self.subTest(data=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.verify_digest(bad, digest)
        with self.assertRaises(ValueError):
            subject.verify_digest(b'abc', FakeStr(digest))
        with self.assertRaises(ValueError):
            subject.verify_digest(b'abc', '0' * 64)

    def test_historical_wrong_digest_fails_before_parse(self):
        with self.assertRaises(ValueError):
            subject.validate_historical(b'not the authenticated historical node')

    def test_generated_metrics_and_target_identity(self):
        summary = json.loads(self.outputs['summary.json'])
        self.assertEqual(summary['artifact_sha256'], subject.TARGET)
        self.assertEqual(summary['new_unwind_extents'], 16)
        self.assertEqual(summary['compact_pointer_captures'], 74)
        self.assertEqual(summary['descriptor_tag_stores'], 59)
        self.assertEqual(summary['joined_result_slices'], 3)
        location = json.loads(self.outputs['location.json'])
        self.assertEqual((location['name'], location['line'], location['column']),
                         ('l1/src/abci/state.rs', 123, 37))

    def test_real_location_and_literal_association(self):
        literals = {r['label']: r['text'] for r in self.rows(self.outputs['literals.tsv'])}
        self.assertEqual(literals['task_name'], 'node slow abci_state driver')
        self.assertEqual(literals['callback_operation'], 'hardfork_hashes')
        self.assertEqual(literals['owner_increment_label'], 'slow_abci_engine_read_increment')
        self.assertEqual(literals['apply_block_operation'], 'spawn_slow_abci_driver_apply_block')
        self.assertEqual(literals['write_greeting_operation'], 'spawn_slow_abci_driver_write_greeting')

    def test_file_mapping_rejects_unmapped_and_cross_section(self):
        with self.assertRaises(ValueError):
            subject.mapping(self.secs, 0, 16, True)
        sec = next(s for s in self.secs if s['name'] == '.text')
        with self.assertRaises(ValueError):
            subject.mapping([sec], sec['address'] + sec['size'] - 1, 2, True)
        with self.assertRaises(ValueError):
            subject.mapping([sec], sec['address'], 0, True)

    def test_mapping_excludes_nobits_and_ambiguity(self):
        fake = {'name': 'fixture', 'type': 8, 'flags': 6, 'address': 10, 'offset': 0, 'size': 8}
        with self.assertRaises(ValueError):
            subject.mapping([fake], 10, 1, True)
        fake = dict(fake, type=1)
        self.assertEqual(subject.mapping([fake], 10, 1, True)[1], 0)
        with self.assertRaises(ValueError):
            subject.mapping([fake, fake], 10, 1, True)
        with self.assertRaises(ValueError):
            subject.mapping([dict(fake, flags=2)], 10, 1, True)

    def test_fde_overlap_and_boundary(self):
        chosen = {'start': 10, 'end': 20}
        subject.ensure_no_fde_overlap(chosen, [chosen, {'start': 20, 'end': 25}])
        with self.assertRaises(ValueError):
            subject.ensure_no_fde_overlap(chosen, [chosen, {'start': 19, 'end': 25}])
        with self.assertRaises(ValueError):
            subject.ensure_no_fde_overlap(chosen, [chosen, {'start': 9, 'end': 11}])

    def test_ensure_no_fde_overlap_requires_exact_int_range(self):
        class FakeInt(int):
            pass
        chosen = {'start': 10, 'end': 20}
        subject.ensure_no_fde_overlap(chosen, [chosen, {'start': 20, 'end': 25}])
        for bad_chosen, others in [
                ({'start': FakeInt(10), 'end': 20}, [{'start': 20, 'end': 25}]),
                ({'start': 10, 'end': 20.0}, [{'start': 20, 'end': 25}]),
                (chosen, [{'start': 20.0, 'end': 25}]),
                (chosen, [{'start': 20, 'end': FakeInt(25)}]),
                (chosen, [{'start': float('nan'), 'end': 25}]),
                (chosen, [{'start': 20, 'end': True}])]:
            with self.assertRaises(ValueError):
                subject.ensure_no_fde_overlap(bad_chosen, [bad_chosen] + others)

    def test_selected_direct_transfers_and_each_bad_displacement(self):
        for name, site, opcode, target in subject.TRANSFERS:
            with self.subTest(name=name):
                _, _, raw = subject.checked_transfer(self.read, site, opcode, target)
                broken = self.patched(site + len(raw) - 1, bytes([raw[-1] ^ 1]))
                with self.assertRaises(ValueError):
                    subject.checked_transfer(broken, site, opcode, target)

    def test_transfer_requires_exact_addr_and_expectations(self):
        class FakeInt(int):
            pass
        class FakeStr(str):
            pass
        raw = b'\xe8\x00\x00\x00\x00'
        read = lambda addr, length: raw[:length]
        self.assertEqual(subject.direct_transfer(read, 0x100),
                         ('call', 0x105, raw))
        self.assertEqual(subject.checked_transfer(read, 0x100, 'call', 0x105),
                         ('call', 0x105, raw))
        for bad in (FakeInt(0x100), True, 256.0):
            with self.subTest(addr=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.direct_transfer(read, bad)
        for site, op, target in ((FakeInt(0x100), 'call', 0x105),
                                 (0x100, FakeStr('call'), 0x105),
                                 (0x100, 'call', FakeInt(0x105)),
                                 (0x100, 'call', True)):
            with self.assertRaises(ValueError):
                subject.checked_transfer(read, site, op, target)
        with self.assertRaises(ValueError):
            subject.checked_transfer(read, 0x100, 'jmp', 0x105)

    def test_bad_transfer_opcode_rejected(self):
        with self.assertRaises(ValueError):
            subject.checked_transfer(self.patched(0x5a34472, b'\x90'), 0x5a34472,
                                     'call', 0x5647720)

    def test_each_selected_pattern_rejects_a_changed_opcode(self):
        for row in self.rows(self.outputs['patterns.tsv']):
            with self.subTest(label=row['label']):
                site = int(row['site_va'], 16)
                raw = bytes.fromhex(row['raw_hex'])
                subject.require_bytes(self.read, site, raw)
                changed = self.patched(site, bytes([raw[0] ^ 1]))
                with self.assertRaises(ValueError):
                    subject.require_bytes(changed, site, raw)

    def test_require_bytes_requires_exact_expected(self):
        class FakeBytes(bytes):
            pass
        read = lambda addr, length: b'abc'[:length]
        self.assertEqual(subject.require_bytes(read, 0x100, b'abc'), b'abc')
        for bad in (FakeBytes(b'abc'), bytearray(b'abc'), 'abc'):
            with self.subTest(expected=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.require_bytes(read, 0x100, bad)
        class FakeEq(bytes):
            def __eq__(self, other):
                return True
        for bad_actual in (FakeEq(b'xyz'), bytearray(b'abc')):
            with self.assertRaises(ValueError):
                subject.require_bytes(lambda a, n, v=bad_actual: v, 0x100, b'abc')
        with self.assertRaises(ValueError):
            subject.require_bytes(read, 0x100, b'abd')
        with self.assertRaises(ValueError):
            subject.require_bytes(read, 0x100, b'')

    def test_rip_reference_and_opcode_corruption(self):
        target, raw = subject.rip_target(self.read, 0x5a6ce58, b'\x48\x8d\x0d')
        self.assertEqual(target, 0x64b8a00)
        self.assertEqual(len(raw), 7)
        with self.assertRaises(ValueError):
            subject.rip_target(self.patched(0x5a6ce58, b'\x90'), 0x5a6ce58, b'\x48\x8d\x0d')

    @staticmethod
    def relocation_fixture(*entries):
        data = b''.join(struct.pack('<QQq', *row) for row in entries)
        sec = {'name': '.rela.dyn', 'type': 4, 'flags': 2, 'address': 0,
               'offset': 0, 'size': len(data)}
        return data, [sec]

    def test_rip_target_and_immediate_require_exact_opcode(self):
        class FakeBytes(bytes):
            pass
        class FakeInt(int):
            pass
        class FakeStr(str):
            pass
        raw = b'\x48\x8d\x0d\x00\x00\x00\x00'
        read = lambda addr, length: raw[:length]
        self.assertEqual(subject.rip_target(read, 0x100, b'\x48\x8d\x0d'),
                         (0x107, raw))
        self.assertEqual(subject.immediate(read, 0x100, b'\x48\x8d\x0d', '<i'),
                         (0, raw))
        for bad in (FakeBytes(b'\x48\x8d\x0d'), bytearray(b'\x48\x8d\x0d')):
            with self.subTest(opcode=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.rip_target(read, 0x100, bad)
                with self.assertRaises(ValueError):
                    subject.immediate(read, 0x100, bad, '<i')
        with self.assertRaises(ValueError):
            subject.rip_target(read, FakeInt(0x100), b'\x48\x8d\x0d')
        with self.assertRaises(ValueError):
            subject.immediate(read, 0x100, b'\x48\x8d\x0d', FakeStr('<i'))
        with self.assertRaises(ValueError):
            subject.rip_target(read, 0x100, b'\x48\x8d\x05')

    def test_rip_target_and_immediate_reject_empty_opcode(self):
        raw = b'\x48\x8d\x0d\x00\x00\x00\x00'
        read = lambda addr, length: raw[:length]
        self.assertEqual(subject.rip_target(read, 0x100, b'\x48\x8d\x0d'), (0x107, raw))
        with self.assertRaises(ValueError):
            subject.rip_target(read, 0x100, b'')
        with self.assertRaises(ValueError):
            subject.immediate(read, 0x100, b'', '<i')
        with self.assertRaises(ValueError):
            subject.immediate(read, 0x100, b'\x48\x8d\x0d', 'x')

    def test_relocation_positive_and_bad_type(self):
        data, secs = self.relocation_fixture((0x1234, 8, 0x5678))
        self.assertEqual(subject.relative_relocations(data, secs, [0x1234])[0x1234][0], 0x5678)
        data, secs = self.relocation_fixture((0x1234, 1, 0x5678))
        with self.assertRaises(ValueError):
            subject.relative_relocations(data, secs, [0x1234])

    def test_relocations_and_lsda_require_exact_bytes_data(self):
        class FakeBytes(bytes):
            pass
        data, secs = self.relocation_fixture((0x1234, 8, 0x5678))
        self.assertEqual(subject.relative_relocations(data, secs, [0x1234])[0x1234][0],
                         0x5678)
        ldata, lsecs, fde = self.lsda_fixture(b'\xff\xff\x01\x04\x02\x05\x10\x00')
        self.assertEqual(subject.parse_lsda(ldata, lsecs, fde)[0][1], 0x102)
        for bad in (FakeBytes(data), bytearray(data)):
            with self.subTest(data=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.relative_relocations(bad, secs, [0x1234])
        for bad in (FakeBytes(ldata), bytearray(ldata)):
            with self.subTest(data=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.parse_lsda(bad, lsecs, fde)

    def test_relocation_duplicate_missing_and_truncated(self):
        data, secs = self.relocation_fixture((0x1234, 8, 1), (0x1234, 8, 2))
        with self.assertRaises(ValueError):
            subject.relative_relocations(data, secs, [0x1234])
        with self.assertRaises(ValueError):
            subject.relative_relocations(data, secs, [0x1111])
        secs[0]['size'] -= 1
        with self.assertRaises(ValueError):
            subject.relative_relocations(data, secs, [0x1234])

    def test_capture_offsets_and_key_indices(self):
        start, end = 0x4e34d06, 0x4e35155
        rows = subject.parse_captures(self.read(start, end - start))
        self.assertEqual(len(rows), 74)
        self.assertEqual((rows[0][2], rows[0][3]), (0x128, 0))
        self.assertEqual((rows[28][2], rows[28][3]), (0x208, 0x10e8))
        self.assertEqual((rows[41][2], rows[41][3]), (0x270, 0x10f8))
        self.assertEqual((rows[-1][2], rows[-1][3]), (0x370, 0x3908))

    def test_capture_opcode_truncation_and_slot_corruption(self):
        # parse_captures requires exact bytes, so each corrupted copy is
        # converted back to bytes and pinned to the check it targets
        # rather than the type guard.
        raw = bytes(self.read(0x4e34d06, 0x4e35155 - 0x4e34d06))
        self.assertEqual(len(subject.parse_captures(raw)), 74)
        broken = bytearray(raw)
        broken[23] ^= 1
        with self.assertRaisesRegex(ValueError, 'unsupported capture instruction'):
            subject.parse_captures(bytes(broken))
        broken = bytearray(raw)
        broken[23 + 11] ^= 8
        with self.assertRaisesRegex(ValueError, 'capture stack slots not contiguous'):
            subject.parse_captures(bytes(broken))
        with self.assertRaisesRegex(ValueError, 'invalid first capture'):
            subject.parse_captures(raw[:-1])

    def test_captures_require_exact_raw_and_start(self):
        class FakeBytes(bytes):
            pass
        class FakeInt(int):
            pass
        base = 0x128
        raw = bytearray(b'\x49\x8d\x87' + struct.pack('<I', 0)
                        + b'\x4c\x89\xbc\x24' + struct.pack('<I', base)
                        + b'\x48\x89\x84\x24' + struct.pack('<I', base + 8))
        for index in range(2, 74):
            raw += (b'\x49\x8d\x87' + struct.pack('<I', index)
                    + b'\x48\x89\x84\x24' + struct.pack('<I', base + index * 8))
        raw = bytes(raw)
        start = 0x4e35155 - len(raw)
        rows = subject.parse_captures(raw, start)
        self.assertEqual((len(rows), rows[0][2], rows[-1][2]), (74, base, base + 73 * 8))
        for bad in (FakeBytes(raw), bytearray(raw)):
            with self.subTest(raw=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.parse_captures(bad, start)
        for bad in (FakeInt(start), float(start)):
            with self.subTest(start=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.parse_captures(raw, bad)

    def test_descriptor_count_stride_and_corruption(self):
        raw = bytearray(self.read(0x4e35173, 0x4e352fd - 0x4e35173))
        rows = subject.parse_descriptor_stores(raw)
        self.assertEqual((len(rows), rows[-1][2]), (59, 0x570))
        broken = bytearray(raw)
        broken[6] ^= 1
        with self.assertRaises(ValueError):
            subject.parse_descriptor_stores(broken)
        with self.assertRaises(ValueError):
            subject.parse_descriptor_stores(raw[:-1])

    def test_parse_descriptor_stores_requires_exact_int_start(self):
        class FakeInt(int):
            pass
        raw = b''.join(b'\x4c\x89\xa0' + (i * 24).to_bytes(4, 'little', signed=True) for i in range(59))
        self.assertEqual(subject.parse_descriptor_stores(bytearray(raw), 0x1000)[0],
                         (0, 0x1000, 0))
        self.assertEqual(len(subject.parse_descriptor_stores(raw)), 59)
        for bad in (FakeInt(0x1000), 4096.0, True):
            with self.assertRaises(ValueError):
                subject.parse_descriptor_stores(raw, bad)

    def test_pointer_copy_boundaries(self):
        self.assertEqual(subject.map_copy(0xf8, 0x80, 0, 0xb8, 8), 0x78)
        with self.assertRaises(ValueError):
            subject.map_copy(0x137, 0x80, 0, 0xb8, 2)
        with self.assertRaises(ValueError):
            subject.map_copy(0x7f, 0x80, 0, 0xb8, 1)
        with self.assertRaises(ValueError):
            subject.map_copy(0x80, 0x80, 0, 0xb8, 0)

    def test_context_parent_return_to_owner_slot(self):
        fields = {row['label']: int(row['value'], 16)
                  for row in self.rows(self.outputs['immediates.tsv'])}
        fields['parent_copy_source_2'] = fields['parent_copy_destination_1']
        steps = subject.project_parent_owner(fields)
        self.assertEqual([row[-1] for row in steps], [0x38b0, 0x2de0, 0x25f0, 0x840])
        with self.assertRaises(ValueError):
            subject.project_parent_owner(dict(fields, parent_copy_size_3=0x10))
        with self.assertRaises(ValueError):
            subject.project_parent_owner(dict(fields, parent_return_load_stack=0x40))

    def test_track_projection_requires_exact_geometry(self):
        class FakeInt(int):
            pass
        class FakeStr(str):
            pass
        copies = {'gate_mix_first': (0x110, 0x40, 16), 'gate_out_mix_first': (0x40, 0x40, 16),
                  'wrapper_out_mix_first': (0x108, 0x40, 16),
                  'callback_mix_first': (0x2f8, 0x40, 16), 'record_mix_first': (0x40, 0x2b8, 16)}
        args = (copies, 0xd0, 0xc8, 0x2b8, 0x40, 16, 'mix_first')
        self.assertEqual(subject.track_projection(*args), 0)
        for i, bad in [(1, FakeInt(0xd0)), (2, FakeInt(0xc8)), (3, FakeInt(0x2b8)),
                       (4, FakeInt(0x40)), (5, True), (5, 16.0), (6, FakeStr('mix_first'))]:
            changed = list(args); changed[i] = bad
            with self.assertRaises(ValueError):
                subject.track_projection(*changed)

    def test_project_parent_owner_requires_exact_int_fields(self):
        class FakeInt(int):
            pass
        fields = {'parent_return_saved_stack': 0x48,
                  'parent_return_load_stack': 0x48,
                  'parent_pointer_stage_stack': 0x100,
                  'parent_owner_slot': 0x500}
        for i, (source, destination) in enumerate(
                [(0x100, 0x200), (0x200, 0x300), (0x300, 0x400), (0x400, 0x500)], 1):
            fields['parent_copy_source_' + str(i)] = source
            fields['parent_copy_destination_' + str(i)] = destination
            fields['parent_copy_size_' + str(i)] = 0x10
        self.assertEqual([row[-1] for row in subject.project_parent_owner(fields)],
                         [0x200, 0x300, 0x400, 0x500])
        for key in fields:
            for bad in (FakeInt(fields[key]), float(fields[key])):
                with self.assertRaises(ValueError):
                    subject.project_parent_owner(dict(fields, **{key: bad}))

    def test_result_record_projection(self):
        copies = subject.selected_copies(self.read)
        self.assertEqual(subject.track_projection(copies, 0xd0, 0xc8, 0x2b8,
                                                  0x38, 8, 'height_chunk'), 0)
        self.assertEqual(subject.track_projection(copies, 0xd0, 0xc8, 0x2b8,
                                                  0x40, 16, 'mix_first'), 8)
        self.assertEqual(subject.track_projection(copies, 0xd0, 0xc8, 0x2b8,
                                                  0x50, 16, 'mix_second'), 24)
        rows = self.rows(self.outputs['projection.tsv'])
        self.assertEqual([r['record_offset'] for r in rows], ['0x0', '0x8', '0x18'])

    def test_projection_opcode_and_out_of_range_controls(self):
        with self.assertRaises(ValueError):
            subject.selected_copies(self.patched(0x4fc37b0, b'\x90'))
        copies = subject.selected_copies(self.read)
        changed = list(copies['gate_mix_first'])
        changed[1] += 1
        copies['gate_mix_first'] = tuple(changed)
        with self.assertRaises(ValueError):
            subject.track_projection(copies, 0xd0, 0xc8, 0x2b8, 0x40, 16, 'mix_first')
        with self.assertRaises(ValueError):
            subject.track_projection(subject.selected_copies(self.read), 0xd0, 0xc8, 0x2b8,
                                     0x3f, 16, 'mix_first')

    def test_queue_geometries_require_exact_int(self):
        class FakeInt(int):
            pass
        read = lambda addr, n: (bytes([0x48, 0x8d, 0x04, 0x9b]) if addr == 0x581a680
                                else bytes([0x48, 0x89, 0x4c, 0xc2, 0]))
        self.assertEqual(subject.queue_geometry(read, 0x1f, 0x500), (32, 40))
        for mask, offset in [(True, 80), (31.0, 0x500), (FakeInt(0x1f), 0x500),
                             (0x1f, 1280.0), (0x1f, FakeInt(0x500))]:
            with self.assertRaises(ValueError):
                subject.queue_geometry(read, mask, offset)
        self.assertEqual(subject.work_queue_geometry(0x1f, 0x58, 0xb00), (32, 88))
        for args in [(True, 40, 80), (31.0, 88, 2816), (0x1f, 88.0, 0xb00),
                     (0x1f, 0x58, 2816.0), (FakeInt(0x1f), 0x58, 0xb00)]:
            with self.assertRaises(ValueError):
                subject.work_queue_geometry(*args)

    def test_queue_geometry_and_negative_controls(self):
        self.assertEqual(subject.queue_geometry(self.read, 0x1f, 0x500), (32, 40))
        with self.assertRaises(ValueError):
            subject.queue_geometry(self.read, 0x1e, 0x500)
        with self.assertRaises(ValueError):
            subject.queue_geometry(self.patched(0x581a683, b'\x9a'), 0x1f, 0x500)
        with self.assertRaises(ValueError):
            subject.queue_geometry(self.patched(0x581a68b, b'\x82'), 0x1f, 0x500)

    def test_distinct_work_queue_geometry_and_bad_control(self):
        self.assertEqual(subject.work_queue_geometry(0x1f, 0x58, 0xb00), (32, 88))
        with self.assertRaises(ValueError):
            subject.work_queue_geometry(0x1f, 0x28, 0xb00)
        with self.assertRaises(ValueError):
            subject.work_queue_geometry(0x1e, 0x58, 0xb00)
        with self.assertRaises(ValueError):
            subject.work_queue_geometry(0x1f, 0, 0)

    def test_loader_owner_to_block_boundary_projection(self):
        fields = {row['label']: int(row['value'], 16)
                  for row in self.rows(self.outputs['immediates.tsv'])}
        context = {row['label']: int(row['value'], 16)
                   for row in self.rows(self.outputs['context_operands.tsv'])}
        self.assertEqual(subject.check_apply_projection(fields, context), (0x58, 0x58, 0xb00))
        bad_fields = dict(fields, apply_callback_body_stack=0xa0)
        with self.assertRaises(ValueError):
            subject.check_apply_projection(bad_fields, context)
        bad_fields = dict(fields, apply_callback_owner_pointer=0x70)
        with self.assertRaises(ValueError):
            subject.check_apply_projection(bad_fields, context)
        bad_context = dict(context, existing_context_state_slot=0x458)
        with self.assertRaises(ValueError):
            subject.check_apply_projection(fields, bad_context)
        with self.assertRaises(ValueError):
            subject.immediate(self.patched(0x5a34e8f, b'\x90'), 0x5a34e8f,
                              bytes.fromhex('48898424'), '<I')

    def test_check_apply_projection_requires_exact_int_fields(self):
        class FakeInt(int):
            pass
        fields = {'apply_callback_body_stack': 0xb8, 'apply_callback_input_stack': 0x60,
                  'apply_wrapper_owner_stack': 0xb8, 'apply_dispatch_input_stack': 0x60,
                  'apply_callback_owner_pointer': 0x70, 'callback_owner_slot': 0x70,
                  'apply_callback_body_adjustment': 0x10, 'callback_owner_body': 0x10,
                  'apply_wrapper_owner_input': 0x58, 'gate_compact_pointer_slot': 0xb00}
        context = {'existing_owner_context': 0x6a8,
                   'existing_context_state_slot': 0x458, 'existing_owner_input': 0x58}
        self.assertEqual(subject.check_apply_projection(fields, context),
                         (0x58, 0x58, 0xb00))
        for key in fields:
            for bad in (FakeInt(fields[key]), float(fields[key])):
                with self.assertRaises(ValueError):
                    subject.check_apply_projection(dict(fields, **{key: bad}), context)
        for key in context:
            for bad in (FakeInt(context[key]), float(context[key])):
                with self.assertRaises(ValueError):
                    subject.check_apply_projection(fields, dict(context, **{key: bad}))

    def test_same_owner_mode_controls_direct_root_and_apply_arms(self):
        fields = {row['label']: int(row['value'], 16)
                  for row in self.rows(self.outputs['immediates.tsv'])}
        root_mode = fields['root_wrapper_dispatch_base'] + fields['root_dispatch_mode_offset']
        apply_mode = fields['apply_wrapper_dispatch_base'] + fields['apply_dispatch_mode_offset']
        self.assertEqual((root_mode, apply_mode), (0x150, 0x150))
        for site in (0x4f21aa9, 0x4f152bf):
            subject.require_bytes(self.read, site, bytes.fromhex('807e2000'))
            with self.assertRaises(ValueError):
                subject.require_bytes(self.patched(site + 3, b'\x01'), site,
                                      bytes.fromhex('807e2000'))

    def test_write_owner_capture_slot_is_distinct_and_joined(self):
        fields = {row['label']: int(row['value'], 16)
                  for row in self.rows(self.outputs['immediates.tsv'])}
        self.assertEqual(subject.check_write_capture(fields), (0xa8, 0x28))
        self.assertNotEqual(fields['callback_owner_slot'], fields['callback_write_owner_slot'])
        with self.assertRaises(ValueError):
            subject.check_write_capture(dict(fields, constructor_write_arg_load=0x40))
        with self.assertRaises(ValueError):
            subject.check_write_capture(dict(fields, callback_write_body_stack=0x70))
        with self.assertRaises(ValueError):
            subject.check_write_capture(dict(fields, callback_write_owner_slot=0xa0))

    def test_check_write_projection_requires_exact_stacks(self):
        class FakeInt(int):
            pass
        copies = {}
        for name, offset, width in [('first', 0, 16), ('second', 16, 16), ('last', 32, 8)]:
            copies['write_callback_' + name] = (0xc0 + offset, 0xc0 + offset, width)
            copies['write_stage_' + name] = (0x80 + offset, offset, width)
            copies['write_store_' + name] = (offset, offset, width)
        rows = subject.check_write_projection(copies, 0xc0, 0x40)
        self.assertEqual([(r[1], r[2], r[3]) for r in rows], [(0, 16, 0), (16, 16, 16), (32, 8, 32)])
        for result_stack, callback_stack in [(FakeInt(0xc0), 0x40), (0xc0, FakeInt(0x40)),
                                             (192.0, 0x40), (0xc0, 64.0)]:
            with self.assertRaises(ValueError):
                subject.check_write_projection(copies, result_stack, callback_stack)

    def test_check_write_capture_requires_exact_int_fields(self):
        class FakeInt(int):
            pass
        fields = {'constructor_write_capture_stack': 0xa8,
                  'constructor_copy_source_stack': 0,
                  'constructor_copy_length': 0xb0,
                  'constructor_write_arg_save': 0x48,
                  'constructor_write_arg_load': 0x48,
                  'callback_write_body_stack': 0x68,
                  'callback_write_input_stack': 0x40,
                  'callback_write_owner_slot': 0xa8,
                  'write_owner_body_input': 0x28}
        self.assertEqual(subject.check_write_capture(fields), (0xa8, 0x28))
        for key in fields:
            for bad in (FakeInt(fields[key]), float(fields[key])):
                with self.assertRaises(ValueError):
                    subject.check_write_capture(dict(fields, **{key: bad}))

    def test_apply_result_to_second_owner_slot_and_corruption(self):
        copies = subject.selected_copies(self.read)
        rows = subject.check_write_projection(copies, 0xc0, 0x40)
        self.assertEqual([(r[1], r[2], r[3]) for r in rows], [(0, 16, 0), (16, 16, 16), (32, 8, 32)])
        damaged = dict(copies)
        altered = list(damaged['write_stage_second'])
        altered[1] += 1
        damaged['write_stage_second'] = tuple(altered)
        with self.assertRaises(ValueError):
            subject.check_write_projection(damaged, 0xc0, 0x40)
        with self.assertRaises(ValueError):
            subject.selected_copies(self.patched(0x4fcc092, b'\x90'))

    def test_sentinel_subtraction_overflow_boundaries(self):
        sign, mask = 1 << 63, (1 << 64) - 1
        for value in (0, 1, sign - 1, sign, sign + 1, mask):
            result = (0 - value) & mask
            overflow = bool((0 ^ value) & (0 ^ result) & sign)
            self.assertEqual(overflow, value == sign)
        with self.assertRaises(ValueError):
            subject.require_bytes(self.patched(0x5a3448b, b'\x70'), 0x5a3448b, b'\x71\x0d')

    @staticmethod
    def lsda_fixture(raw):
        sec = {'name': '.gcc_except_table', 'type': 1, 'flags': 2,
               'address': 0x200, 'offset': 0, 'size': len(raw)}
        return bytes(raw), [sec], {'lsda': 0x200, 'start': 0x100, 'end': 0x120}

    def test_lsda_bounds_and_unwind_link(self):
        data, secs, fde = self.lsda_fixture(b'\xff\xff\x01\x04\x02\x05\x10\x00')
        rows = subject.parse_lsda(data, secs, fde)
        self.assertEqual((rows[0][1], rows[0][2], rows[0][3]), (0x102, 0x107, 0x110))
        self.assertEqual(subject.callsite_witness(rows, 0x102, 5), rows[0])
        self.assertIsNone(subject.callsite_witness(rows, 0x108, 1))
        with self.assertRaises(ValueError):
            subject.callsite_witness(rows, 0x106, 2)
        with self.assertRaises(ValueError):
            subject.callsite_witness(rows + rows, 0x102, 5)
        actual = self.rows(self.outputs['unwind_links.tsv'])
        self.assertEqual(len(actual), 33)
        self.assertTrue(all(row['status'] == 'covered' for row in actual))

    def test_callsite_witness_requires_exact_site_and_length(self):
        class FakeInt(int):
            pass
        rows = [(0, 0x100, 0x110, None, 0, b'')]
        self.assertEqual(subject.callsite_witness(rows, 0x102, 5), rows[0])
        self.assertIsNone(subject.callsite_witness(rows, 0x110, 1))
        for site, length in ((FakeInt(0x102), 5), (0x102, FakeInt(5)),
                             (0x102, True), (256.0, 5), (0x102, 5.0), (-1, 1), (-256, 512)):
            with self.assertRaises(ValueError):
                subject.callsite_witness(rows, site, length)

    def test_lsda_rejects_truncation_and_outside_extent(self):
        data, secs, fde = self.lsda_fixture(b'\xff\xff\x01\x04\x1f\x04\x00\x00')
        with self.assertRaises(ValueError):
            subject.parse_lsda(data, secs, fde)

    def test_read_va_requires_exact_bytes_data(self):
        class FakeBytes(bytes):
            pass
        sec = {'name': '.text', 'type': 1, 'flags': 6, 'address': 0x100,
               'offset': 0, 'size': 6}
        self.assertEqual(subject.read_va(b'abcdef', [sec], 0x100, 3), b'abc')
        for bad in (FakeBytes(b'abcdef'), bytearray(b'abcdef'), 'abcdef'):
            with self.subTest(data=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.read_va(bad, [sec], 0x100, 3)
        with self.assertRaises(ValueError):
            subject.read_va(b'abcdef', [sec], 0x106, 1)

    def test_lsda_pointer_must_belong_to_exception_section(self):
        data, secs, fde = self.lsda_fixture(b'\xff\xff\x01\x04\x02\x05\x10\x00')
        other = dict(secs[0], name='another_section', address=0x300)
        fde['lsda'] = 0x300
        with self.assertRaises(ValueError):
            subject.parse_lsda(data, secs + [other], fde)
        data, secs, fde = self.lsda_fixture(b'\xff\xff\x01\x04\x02\x05\x10')
        with self.assertRaises(ValueError):
            subject.parse_lsda(data, secs, fde)
        data, secs, fde = self.lsda_fixture(b'\xfe\xff\x01\x00')
        with self.assertRaises(ValueError):
            subject.parse_lsda(data, secs, fde)


class ExactMapCopyTest(unittest.TestCase):
    def test_map_copy_requires_exact_int_geometry(self):
        class FakeInt(int):
            def __radd__(self, other):
                return 999999
        for args in [(248.0, 0x80, 0, 0xb8, 8), (0xf8, True, 0, 0xb8, 8),
                     (FakeInt(0xf8), 0x80, 0, 0xb8, 8), (0xf8, 0x80, 0, 0xb8, 8.0)]:
            with self.assertRaises(ValueError):
                subject.map_copy(*args)
        self.assertEqual(subject.map_copy(0xf8, 0x80, 0, 0xb8, 8), 0x78)



class ExactSectionAndTableRowsTest(unittest.TestCase):

    def _sec(self, name='.text', typ=1, flags=6, addr=0x1000, off=0, size=0x100):
        return {'name': name, 'type': typ, 'flags': flags,
                'address': addr, 'offset': off, 'size': size}

    def test_mapping_rows_and_offsets(self):
        data = bytes(range(256)) * 2
        self.assertEqual(subject.read_va(data, [self._sec()], 0x1004, 4), data[4:8])
        for rows in ([self._sec(typ='1')], [self._sec(off=-4)], [{'name': '.text'}]):
            with self.assertRaises(ValueError):
                subject.read_va(data, rows, 0x1000, 4)
        with self.assertRaises(ValueError):
            subject.mapping([self._sec()], 0x1000, 4, 1)

    def test_relocation_wanted_and_descriptor_raw(self):
        blob = struct.pack('<QQq', 1, 8, 0x1000) + bytes(64)
        secs = [self._sec('.rela.dyn', 4, 2, 0x2000, 0, 24)]
        with self.assertRaises(ValueError):
            subject.relative_relocations(blob, secs, [True])
        stores = b''.join(b'\x4c\x89\xa0' + struct.pack('<i', 24 * i) for i in range(59))
        self.assertEqual(len(subject.parse_descriptor_stores(stores)), 59)
        with self.assertRaises(ValueError):
            subject.parse_descriptor_stores(bytearray(stores))

    def test_fde_and_callsite_rows(self):
        with self.assertRaises(ValueError):
            subject.ensure_no_fde_overlap({'start': 50, 'end': 40}, [{'start': 0, 'end': 30}])
        with self.assertRaises(ValueError):
            subject.callsite_witness([(0, 0.5, 100, None, 0, b'')], 10, 4)
        with self.assertRaises(ValueError):
            subject.callsite_witness([(0, 1)], 10, 4)

    def test_tsv_hex_and_targets(self):
        self.assertEqual(subject.tsv(['a', 'b'], [('x', 1)]), b'a\tb\nx\t1\n')
        for header, rows in (('ab', [('x', 'y')]), (['a'], [{'a': 1}]), (['a'], [(True,)])):
            with self.assertRaises(ValueError):
                subject.tsv(header, rows)
        self.assertEqual(subject.as_hex(16), '0x10')
        for bad in (True, -3, 1.5):
            with self.assertRaises(ValueError):
                subject.as_hex(bad)
        with self.assertRaises(ValueError):
            subject.rip_target(lambda a, n: b'\xe8' + struct.pack('<i', -0x2000), 0x1000, b'\xe8')
        with self.assertRaises(ValueError):
            subject.rip_target(lambda a, n: b'\xe8\x01', 0x1000, b'\xe8')
        with self.assertRaises(ValueError):
            subject.immediate(lambda a, n: bytes(8), 0x1000, b'\x00', 'z')
        with self.assertRaises(ValueError):
            subject.track_projection({}, 0, 0, 0, 0, 8, 'x')
        with self.assertRaises(ValueError):
            subject.check_write_capture({})


class SectionExactStoredFieldsTest(unittest.TestCase):
    def test_respelled_section_fields_refuse(self):
        # A str-subclass key hash-equal to a section field name
        # supplied that field through dict lookup. Exact stored
        # keys behave the same.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = {'name': '.text', 'type': 1, 'flags': 2,
                'address': 0x1000, 'offset': 0x40, 'size': 0x100}
        self.assertEqual(subject.mapping([good], 0x1010, 8), (good, 0x50))
        for field in ('name', 'type', 'flags', 'address', 'offset', 'size'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                subject.mapping([respell(good, field)], 0x1010, 8)


if __name__ == '__main__':
    unittest.main()


class LsdaOrderWitnessRangeTest(unittest.TestCase):

    def _lsda(self, rows, **fkw):
        table = b''.join(bytes(r) for r in rows)
        data = bytes([0xff, 0xff, 1, len(table)]) + table
        secs = [dict(name='.gcc_except_table', type=1, flags=2, address=0x1000, offset=0, size=len(data))]
        fde = dict(start=0x2000, end=0x2010, lsda=0x1000, role='r')
        fde.update(fkw)
        return data, secs, fde

    def test_lsda_requires_ordered_positive_rows(self):
        for rows in [[(0, 0, 0, 0)], [(0, 4, 0, 0), (2, 2, 0, 0)],
                     [(4, 2, 0, 0), (0, 2, 0, 0)]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                subject.parse_lsda(*self._lsda(rows))
        with self.assertRaises(ValueError):
            subject.parse_lsda(*self._lsda([(0, 2, 0, 0)], start=(1 << 64) - 8, end=(1 << 64) + 8))
        self.assertEqual(len(subject.parse_lsda(*self._lsda([(0, 2, 1, 0)]))), 1)

    def test_witness_ranges_stay_in_u64_space(self):
        row = (0, 0x100, 0x110)
        for rows, site, length in [([row], (1 << 64) - 2, 10),
                                   ([(0, 0x100, (1 << 64) + 100)], 0x100, 5)]:
            with self.subTest(site=site), self.assertRaises(ValueError):
                subject.callsite_witness(rows, site, length)
        self.assertEqual(subject.callsite_witness([row], 0x100, 5), row)


class FdeExactStoredFieldsTest(unittest.TestCase):
    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to an FDE field name supplied
        # that field through dict lookup; a missing 'lsda' raised
        # KeyError instead of the module's ValueError. Exact stored
        # keys behave the same.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = {'start': 0x2000, 'end': 0x2010, 'lsda': None}
        other = [{'start': 0x3000, 'end': 0x3010}]
        subject.ensure_no_fde_overlap(good, other)
        self.assertEqual(subject.parse_lsda(b'', [], good), [])
        for field in ('start', 'end'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                subject.ensure_no_fde_overlap(respell(good, field), other)
        with self.assertRaises(ValueError):
            subject.parse_lsda(b'', [], respell(good, 'lsda'))
        with self.assertRaises(ValueError):
            subject.parse_lsda(b'', [], {'start': 0x2000, 'end': 0x2010})
