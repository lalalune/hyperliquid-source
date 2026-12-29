"""Node #115 non-.text data-window accounting and corruption controls."""
import copy
import errno
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress


class DataWindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.components = json.loads((ROOT / 'research/components.json').read_text())['components']
        cls.coverage = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', cls.components)
        cls.data = {row['id']: row for row in cls.coverage['data_windows']}

    def test_registered_tables_have_exact_data_metrics(self):
        f64 = self.data['node115-constants-scheduled-factor-f64-data']
        names = self.data['node115-constants-awsname-variants-data']
        self.assertEqual((f64['section'], f64['start'], f64['bytes'], f64['raw_equal_bytes'],
                          f64['relocation_bytes'], f64['non_relocation_bytes']),
                         ('.rodata', 0x4671D0, 632, 632, 0, 632))
        self.assertTrue(f64['raw_equal'] and f64['relocation_qualified'])
        self.assertEqual((names['section'], names['start'], names['bytes'], names['raw_equal_bytes'],
                          names['relocation_bytes'], names['non_relocation_bytes'],
                          names['equal_non_relocation_bytes']),
                         ('.data.rel.ro', 0x63F8788, 1264, 1264, 632, 632, 632))
        self.assertTrue(names['raw_equal'] and names['relocation_qualified'])
        self.assertEqual(names['raw_difference_offsets'], [])
        self.assertEqual(names['non_relocation_difference_offsets'], [])
        secp = [r for key, r in self.data.items() if key.startswith('node115-native-secp-rodata-')]
        self.assertEqual(len(secp), 46)
        self.assertTrue(all(r['section'] == '.rodata' and r['raw_equal']
                            and r['dependency'] == 'native-libraries' and not r['relocation_bytes']
                            for r in secp))
        self.assertEqual(sum(r['bytes'] for r in secp), 2187332)
        self.assertEqual(self.data['node115-native-secp-rodata-9880e0']['end'], 0xb9dd00)
        zstd = self.data['node115-zstd-rodata-980c84']
        self.assertEqual((zstd['section'], zstd['start'], zstd['end'], zstd['raw_equal_bytes'],
                          zstd['relocation_bytes'], zstd['dependency']),
                         ('.rodata', 0x980c84, 0x986260, 21980, 0, 'native-libraries'))
        totals = self.coverage['data_totals']['node115']
        for metric in ('bytes', 'raw_equal_bytes', 'relocation_bytes'):
            self.assertEqual(totals[metric], sum(r[metric] for r in self.data.values()))
        for section in ('.rodata', '.data.rel.ro'):
            self.assertEqual(self.coverage['data_sections']['node115'][section]['bytes'],
                             sum(r['bytes'] for r in self.data.values() if r['section'] == section))
        self.assertFalse(set(self.data) & {row['id'] for row in self.coverage['windows']})
        code_registry = byte_progress.load_registry(ROOT, 'research/byte-windows.json')
        self.assertNotIn('data_windows', code_registry)
        scoped = dict(code_registry)
        scoped.pop('shards', None)
        scoped['windows'] = []
        scoped['evidence_sha256'] = {}
        (ROOT / 'work').mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', dir=ROOT / 'work',
                                         encoding='utf-8') as stream:
            json.dump(scoped, stream)
            stream.flush()
            coverage = byte_progress.load_coverage(
                ROOT, str(Path(stream.name).relative_to(ROOT)), self.components)
        self.assertEqual(coverage['data_totals']['node115'], totals)

    def test_named_r_x86_64_64_relocations_fail_closed(self):
        # 16-byte C++ __class_type_info: vptr (kind 1 named symbol) + _ZTS ptr (kind 8 relative)
        target = bytes(16)
        dynamic = {
            0x2000: (1, 16, '_ZTVN10__cxxabiv117__class_type_infoE'),
            0x2008: (8, 0x96c500),
        }
        fields = [
            {'offset': 0, 'width': 8, 'kind': 1, 'addend': 16, 'symbol': '_ZTVN10__cxxabiv117__class_type_infoE'},
            {'offset': 8, 'width': 8, 'kind': 8, 'addend': 0x96c500},
        ]
        row = byte_progress.compare_data(target, target, fields, dynamic, 0x2000)
        self.assertEqual((row['bytes'], row['raw_equal_bytes'], row['relocation_bytes'],
                          row['non_relocation_bytes'], row['equal_non_relocation_bytes']),
                         (16, 16, 16, 0, 0))
        self.assertTrue(row['raw_equal'] and row['relocation_qualified'])
        for bad_fields, bad_dynamic, message in (
                ([{'offset': 0, 'width': 8, 'kind': 1, 'addend': 16}, fields[1]], dynamic, 'non-empty dynamic symbol name'),
                ([{**fields[0], 'symbol': '__cxa_pure_virtual'}, fields[1]], dynamic, 'differs from the authenticated'),
                ([{**fields[0], 'addend': 0}, fields[1]], dynamic, 'differs from the authenticated'),
                ([fields[1]], dynamic, 'record every dynamic relocation'),
                (fields, {0x2000: (1, 16), 0x2008: (8, 0x96c500)}, 'differs from the authenticated'),
                # Pure R_X86_64_RELATIVE all-pointer window must still be rejected
                ([{'offset': 0, 'width': 8, 'kind': 8, 'addend': 0x1}, {'offset': 8, 'width': 8, 'kind': 8, 'addend': 0x2}],
                 {0x2000: (8, 0x1), 0x2008: (8, 0x2)}, 'No comparable non-relocation data bytes'),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                byte_progress.compare_data(target, target, bad_fields, bad_dynamic, 0x2000)
        with self.assertRaisesRegex(ValueError, 'zero-filled'):
            byte_progress.compare_data(b'\x01' + target[1:], target, fields, dynamic, 0x2000)

    def test_relative_relocations_fail_closed(self):
        target = bytes(8) + bytes(range(16))
        dynamic = {0x1000: (8, 0x5000)}
        fields = [{'offset': 0, 'width': 8, 'kind': 8, 'addend': 0x5000}]
        row = byte_progress.compare_data(target, target, fields, dynamic, 0x1000)
        self.assertEqual((row['bytes'], row['raw_equal_bytes'], row['relocation_bytes'],
                          row['non_relocation_bytes'], row['equal_non_relocation_bytes']),
                         (24, 24, 8, 16, 16))
        self.assertTrue(row['raw_equal'] and row['relocation_qualified'])
        for bad_fields, bad_dynamic, message in (
                ([], dynamic, 'record every dynamic relocation'),
                ([{**fields[0], 'addend': 0x5008}], dynamic, 'differs from the authenticated'),
                (fields, {}, 'differs from the authenticated'),
                (fields, {**dynamic, 0x1010: (8, 0x5010)}, 'record every dynamic relocation')):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                byte_progress.compare_data(target, target, bad_fields, bad_dynamic, 0x1000)
        # A slot starting before the window but overlapping its first bytes
        # is in the window's extent too: unrecorded, it must not pass with
        # its bytes counted as comparable non-relocation bytes.
        with self.assertRaisesRegex(ValueError, 'record every dynamic relocation'):
            byte_progress.compare_data(target, target, [], {0xffc: (8, 0x5000)}, 0x1000)
        # A slot ending exactly at the window start does not overlap it.
        row = byte_progress.compare_data(target, target, [], {0xff8: (8, 0x5000)}, 0x1000)
        self.assertEqual(row['relocation_bytes'], 0)
        changed_pointer = b'\1' + target[1:]
        with self.assertRaisesRegex(ValueError, 'zero-filled'):
            byte_progress.compare_data(changed_pointer, target, fields, dynamic, 0x1000)
        changed_length = target[:8] + b'\xff' + target[9:]
        row = byte_progress.compare_data(changed_length, target, fields, dynamic, 0x1000)
        self.assertFalse(row['raw_equal'] or row['relocation_qualified'])
        self.assertEqual(row['non_relocation_difference_offsets'], [8])

    def stage_f64(self, folder):
        root = Path(folder)
        registry = byte_progress.load_registry(ROOT, 'research/data-windows.json')
        item = next(row for row in registry['data_windows']
                    if row['id'] == 'node115-constants-scheduled-factor-f64-data')
        paths = {item['source']['path'], item['evidence'], 'provenance/artifacts.json',
                 registry['targets']['node115']['path']}
        for path in paths:
            dest = root / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            if path.startswith('artifacts/'):
                try:
                    os.link(ROOT / path, dest)
                except OSError as error:
                    if error.errno != errno.EXDEV:
                        raise
                    shutil.copyfile(ROOT / path, dest)
            else:
                shutil.copyfile(ROOT / path, dest)
        staged = {'schema_version': 1, 'targets': {'node115': registry['targets']['node115']},
                  'evidence_sha256': {path: registry['evidence_sha256'][path]
                                      for path in (item['source']['path'], item['evidence'])},
                  'windows': [], 'data_windows': [copy.deepcopy(item)]}
        (root / 'research/byte-windows.json').write_text(json.dumps(staged))
        return root, staged

    def test_wrong_section_digest_source_and_overlap_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root, registry = self.stage_f64(folder)
            registry['data_windows'][0]['section'] = '.data.rel.ro'
            (root / 'research/byte-windows.json').write_text(json.dumps(registry))
            with self.assertRaisesRegex(ValueError, 'declared file-backed section'):
                byte_progress.load_coverage(root, 'research/byte-windows.json', self.components)
        with tempfile.TemporaryDirectory() as folder:
            root, registry = self.stage_f64(folder)
            registry['data_windows'][0]['target_body_sha256'] = '0' * 64
            (root / 'research/byte-windows.json').write_text(json.dumps(registry))
            with self.assertRaisesRegex(ValueError, 'Target data-window digest/extent changed'):
                byte_progress.load_coverage(root, 'research/byte-windows.json', self.components)
        with tempfile.TemporaryDirectory() as folder:
            root, registry = self.stage_f64(folder)
            source = root / registry['data_windows'][0]['source']['path']
            changed = bytearray(source.read_bytes())
            changed[0] ^= 1
            source.write_bytes(changed)
            with self.assertRaisesRegex(ValueError, 'Byte evidence digest changed'):
                byte_progress.load_coverage(root, 'research/byte-windows.json', self.components)
        with tempfile.TemporaryDirectory() as folder:
            root, registry = self.stage_f64(folder)
            duplicate = copy.deepcopy(registry['data_windows'][0])
            duplicate['id'] = 'duplicate-data-extent'
            registry['data_windows'].append(duplicate)
            (root / 'research/byte-windows.json').write_text(json.dumps(registry))
            with self.assertRaisesRegex(ValueError, 'Overlapping target windows'):
                byte_progress.load_coverage(root, 'research/byte-windows.json', self.components)


if __name__ == '__main__':
    unittest.main()
