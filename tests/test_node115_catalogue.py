"""Controls for target exclusivity and honest progress accounting."""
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
import catalogue


class CatalogueTests(unittest.TestCase):
    def setUp(self):
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']
        self.progress = json.loads((ROOT / 'research/progress.json').read_text())

    def test_published_data_ranges_round_trip_without_duplicate_fields(self):
        data = dict(id='pair', address=32, size=16, start=32, end=48, bytes=16,
                    raw_equal=False, raw_difference_offsets=[1, 9])
        other = dict(id='different', address=40, size=8, start=32, bytes=16)
        coverage = dict(windows=[], data_windows=[data, other])
        original = copy.deepcopy(coverage)
        published = catalogue.published_coverage(coverage)
        self.assertEqual(coverage, original)
        row, retained = published['data_windows']
        self.assertNotIn('address', row)
        self.assertNotIn('size', row)
        self.assertEqual(retained, other)
        self.assertNotIn('raw_difference_offsets', row)
        self.assertEqual(dict(row, address=row['start'], size=row['bytes'],
                              raw_difference_offsets=[1, 9]), data)

    def test_published_code_windows_keep_comparisons_and_raw_source_kinds(self):
        raw = dict(id='raw', raw_equal=True, source_kind='sysroot', raw_difference_offsets=[])
        qualified = dict(id='qualified', raw_equal=False, source_kind='probe',
                         raw_difference_offsets=[3], relocation_qualified=True)
        data = dict(id='data', raw_equal=False, source_kind='constants')
        coverage = dict(windows=[raw, qualified], data_windows=[data])
        original = copy.deepcopy(coverage)
        published = catalogue.published_coverage(coverage)
        self.assertEqual(coverage, original)
        self.assertNotIn('source_kind', published['windows'][1])
        kinds = {row['id']: row['source_kind'] for row in original['windows']}
        restored = copy.deepcopy(published)
        row = restored['windows'][1]
        row['source_kind'] = kinds[row['id']]
        for row, before in zip(restored['windows'], original['windows']):
            self.assertNotIn('raw_difference_offsets', row)
            row['raw_difference_offsets'] = before['raw_difference_offsets']
        self.assertEqual(restored, original)

    def test_generated_files_fit_github_and_data_rows_have_their_own_file(self):
        code = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text())
        data = json.loads((ROOT / 'research/catalogue/data-coverage.json').read_text())
        self.assertNotIn('data_windows', code)
        self.assertEqual(set(data), {'schema_version', 'total_windows', 'shards'})
        self.assertEqual(data['schema_version'], 1)
        expected_total = sum(t['windows'] for t in code['data_totals'].values())
        self.assertEqual(data['total_windows'], expected_total)
        loaded_rows = 0
        for shard in data['shards']:
            shard_doc = json.loads((ROOT / shard).read_text())
            self.assertEqual(set(shard_doc), {'data_windows'})
            loaded_rows += len(shard_doc['data_windows'])
        self.assertEqual(loaded_rows, expected_total)
        for name in ('research/catalogue/byte-coverage.json', 'research/catalogue/data-coverage.json',
                     *data['shards'], 'docs/PROGRESS.md'):
            self.assertLess((ROOT / name).stat().st_size, 100 * 1024 * 1024, name)

    def test_published_data_shards_splits_chunks_deterministically(self):
        rows = [{'id': f'w{i}'} for i in range(5)]
        files = catalogue.published_data_shards(rows, shard_rows=2)
        index = json.loads(files[catalogue.DATA_COVERAGE_INDEX])
        self.assertEqual(index['total_windows'], 5)
        self.assertEqual(index['shards'], [
            'research/catalogue/data-coverage/01.json',
            'research/catalogue/data-coverage/02.json',
            'research/catalogue/data-coverage/03.json',
        ])
        reconstructed = [w for s in index['shards'] for w in json.loads(files[s])['data_windows']]
        self.assertEqual(reconstructed, rows)

    def test_all_scope_is_node115_with_no_unearned_gates(self):
        self.assertEqual(len(self.components), 23)
        self.assertEqual({c['artifact'] for c in self.components}, {'node115'})
        catalogue.validate_progress(self.components, self.progress, ROOT)
        self.assertEqual(catalogue.progress_totals(self.components, self.progress), (72, 92))
        for comp_id, row in self.progress['components'].items():
            self.assertEqual(
                row['gates'],
                {'mapped': True, 'built': True, 'behavior': True, 'identity': comp_id in {'constants', 'serialization', 'storage'}},
                f'unexpected gates on {comp_id}',
            )

    def test_completed_gate_requires_evidence(self):
        progress = copy.deepcopy(self.progress)
        first = progress['components'][self.components[0]['id']]
        first['gates']['built'] = True
        first['evidence'] = []
        with self.assertRaisesRegex(ValueError, 'Completed gates require reviewed evidence'):
            catalogue.validate_progress(self.components, progress, ROOT)

    def test_old_target_cannot_enter_generated_scope(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'research').mkdir()
            components = copy.deepcopy(self.components)
            components[0]['artifact'] = 'node94'
            (root / 'research/components.json').write_text(json.dumps({'components': components}, sort_keys=True))
            (root / 'research/progress.json').write_text(json.dumps(self.progress, sort_keys=True))
            for row in self.progress['components'].values():
                for ev in row.get('evidence', []):
                    dest = root / ev
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes((ROOT / ev).read_bytes())
            with self.assertRaisesRegex(ValueError, 'Only node115'):
                catalogue.generate(root)

    def stage_registry(self, folder):
        root = Path(folder)
        registry = byte_progress.load_registry(ROOT, 'research/byte-windows.json')
        paths = set(registry['evidence_sha256']) | {'provenance/artifacts.json'}
        paths |= {t['path'] for t in registry['targets'].values()}
        for path in paths:
            dest = root / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            # Copies of small records can be mutated without changing originals;
            # the large, immutable input is linked and never written here.
            # A hard link fails when the staging directory is on another
            # filesystem (EXDEV, e.g. a tmpfs TMPDIR); copy in that case.
            if path.startswith('artifacts/'):
                try:
                    os.link(ROOT / path, dest)
                except OSError as error:
                    if error.errno != errno.EXDEV:
                        raise
                    shutil.copyfile(ROOT / path, dest)
            else:
                dest.write_bytes((ROOT / path).read_bytes())
        dest_reg = root / 'research/byte-windows.json'
        dest_reg.parent.mkdir(parents=True, exist_ok=True)
        dest_reg.write_text(json.dumps(registry, separators=(',', ':'), sort_keys=True) + '\n')
        return root, registry

    def test_work_item_manifests_count_both_spellings_once_per_packet(self):
        # verify_packets accepts MANIFEST.sha256 and manifest.sha256; the
        # catalogue inventory must not report lowercase-spelled packets as
        # manifest-less, nor double-count a packet carrying both spellings.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'src').mkdir()
            packets = {'upper': ('MANIFEST.sha256',), 'lower': ('manifest.sha256',),
                       'both': ('MANIFEST.sha256', 'manifest.sha256'), 'none': ()}
            for name, manifests in packets.items():
                packet = root / 'research/work-items' / name
                packet.mkdir(parents=True)
                (packet / 'README.md').write_text('packet\n')
                for manifest in manifests:
                    (packet / manifest).write_text('manifest\n')
            inventory = catalogue.implementation_inventory(root)
            self.assertEqual(inventory['work_items'], 4)
            self.assertEqual(inventory['work_item_manifests'], 3)

    def test_manifest_only_adapter_cannot_cover_an_unregistered_rust_area(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ('first/lib.rs', 'second/src/lib.rs', 'adapter/Cargo.toml'):
                path = root / 'src' / name
                path.parent.mkdir(parents=True)
                path.touch()
            inventory = catalogue.implementation_inventory(root)
            component = self.components[0]
            component['implementation_paths'] = ['src/first', 'src/adapter']
            rendered = '\n'.join(catalogue.render_completion_details([component], self.progress, inventory=inventory))
            self.assertIn('registered in `components.json` | 1/2 | 50.00%', rendered)
            component['implementation_paths'].append('src/second')
            rendered = '\n'.join(catalogue.render_completion_details([component], self.progress, inventory=inventory))
            self.assertIn('registered in `components.json` | 2/2 | 100.00%', rendered)
            self.assertIn('**3 implementation paths**', rendered)

    def test_module_code_counts_only_functions_the_module_owns(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            packet = root / 'research/work-items/RE-011-node115-evm-mapped-inventory'
            packet.mkdir(parents=True)
            rows = [(100, 10, 'evm_owned'), (200, 20, 'evm_owned'), (300, 30, 'evm_owned'),
                    (400, 40, 'registered_elsewhere:risk'), (500, 50, 'evm_owned')]
            (packet / 'inventory.tsv').write_text('start\tend\tsize\townership_status\n' + ''.join(
                f'{start:#x}\t{start + size:#x}\t{size}\t{kind}\n' for start, size, kind in rows))
            window = {'target': 'node115', 'relocation_qualified': True}
            coverage = {'windows': [{**window, 'component': 'evm', 'start': 100, 'bytes': 10},
                                    {**window, 'component': 'evm', 'start': 200, 'bytes': 20, 'dependency': 'x'},
                                    {**window, 'component': 'risk', 'start': 300, 'bytes': 30}]}
            code = catalogue.module_code(root, [{'id': 'evm'}, {'id': 'risk'}], coverage)
        # 200 is a library, 300 is registered to risk and 400 is classed as risk's.
        self.assertEqual(code, {'evm': {100: (10, True), 500: (50, False)}, 'risk': {300: (30, True)}})

    def test_supported_milestones_need_a_declared_scope_and_a_network(self):
        gates = dict.fromkeys(('mapped', 'built', 'behavior', 'identity'), True)
        progress = {'gates': gates, 'components': {
            'open': {'gates': gates, 'total_function_windows': None},
            'closed': {'gates': gates, 'total_function_windows': 5}}}
        def requirements(network):
            return [{'id': 'RR-01', 'status': 'approved'}, {'id': 'RR-07', 'status': 'approved'},
                    {'id': 'RR-08', 'status': network}, {'id': 'RR-09', 'status': 'approved'},
                    {'id': 'RR-11', 'status': 'approved'}]
        # One built gate, four gates with a declared total, then delivery.
        self.assertEqual(catalogue.supported_milestones(progress, requirements('open')), (6, 12, 1, 3))
        self.assertEqual(catalogue.supported_milestones(progress, requirements('approved')), (8, 12, 3, 3))

    def test_index_coverage_counts_coincident_starts_independently_of_the_end(self):
        # A prefix counts once; a window starting inside an indexed extent does not.
        index = [{'start': 100}, {'start': 200}, {'start': 300}, {'start': 500}]
        windows = [{'target': 'node115', 'id': name, 'start': start, 'bytes': size}
                   for name, start, size in [('prefix', 100, 4), ('interior', 140, 10),
                                             ('whole', 200, 100), ('outside', 450, 12)]]
        windows.append({'target': 'visor', 'id': 'different-image', 'start': 300, 'bytes': 8})
        self.assertEqual(catalogue.unwind_start_coverage(index, windows, 'node115'), {
            'indexed_starts': 4, 'compared_indexed_starts': 2,
            'unindexed_window_ids': ['interior', 'outside'], 'unindexed_window_bytes': 22,
        })

    def test_dependency_bytes_do_not_count_as_first_party(self):
        coverage = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', self.components)
        self.assertEqual(set(coverage['targets']), {'node115'})
        dep_rows = [r for r in coverage['windows'] if 'dependency' in r]
        fp_rows = [r for r in coverage['windows'] if 'dependency' not in r]
        dep_bytes = sum(r['bytes'] for r in dep_rows)
        fp_bytes = sum(r['bytes'] for r in fp_rows)
        self.assertGreaterEqual(len(dep_rows), 73567)
        self.assertGreaterEqual(dep_bytes, 28358199)
        self.assertGreaterEqual(len(fp_rows), 5345)
        self.assertGreaterEqual(fp_bytes, 1866215)
        # An unequal dependency row is a comparison, not a match. Its label must say so.
        unmatched = [r for r in dep_rows if not r['relocation_qualified']]
        for row in unmatched:
            if row['id'] == 'node115-vc15-content-3a8cb60':
                self.assertIn('partial', row['label'])
                self.assertEqual(row['non_relocation_difference_offsets'], [6079])
            else:
                self.assertIn('unmatched same-extent candidate', row['label'], row['id'])
        self.assertTrue(all(r['non_relocation_difference_offsets'] for r in unmatched))
        # The three recorded transport residuals count only as comparisons.
        # Check the exact affected bytes for both IpSemaphore FDEs.
        greeting, = [r for r in fp_rows if r['start'] == 0x2ce1590]
        pool, = [r for r in fp_rows if r['start'] == 0x47710e0]
        lock, = [r for r in fp_rows if r['start'] == 0x4774c50]
        # A first-party same-extent candidate is also only a comparison; it must be labelled.
        fp_candidates = [r for r in fp_rows if not r['relocation_qualified']
                         and 'unmatched same-extent candidate' in r['label']]
        self.assertTrue(all(r['non_relocation_difference_offsets'] for r in fp_candidates))
        failed = [r for r in coverage['windows'] if not r['relocation_qualified']]
        self.assertCountEqual([r['id'] for r in failed],
                              [r['id'] for r in (greeting, pool, lock) if not r['relocation_qualified']]
                              + [r['id'] for r in unmatched] + [r['id'] for r in fp_candidates])
        if not pool['relocation_qualified']:
            self.assertEqual((pool['component'], pool['bytes'], pool['raw_equal_bytes']),
                             ('transport', 1402, 1196))
            self.assertEqual(pool['target_body_sha256'],
                             '42a37dbf8d9b6a146327b41470416cde070ebc827dfadb5eab9e9f24132ab677')
            starts = [173, 188, 211, 368, 376, 384, 407, 426, 441, 456, 464, 478, 491, 499,
                      507, 536, 558, 565, 574, 582, 1106, 1121, 1143, 1278]
            self.assertEqual(pool['non_relocation_difference_offsets'],
                             [i for start in starts for i in (start, start + 1)])
        if not lock['relocation_qualified']:
            self.assertEqual((lock['component'], lock['bytes'], lock['raw_equal_bytes']),
                             ('transport', 603, 504))
            self.assertEqual(lock['target_body_sha256'],
                             '74d3aa58fe431e2fb6414c156199bae8cc589417483a2665b0155c8eebbe5d7f')
            self.assertEqual(lock['non_relocation_difference_offsets'],
                             [*range(403, 411), *range(473, 481)])
        if not greeting['relocation_qualified']:
            self.assertEqual((greeting['component'], greeting['bytes'], greeting['raw_equal'],
                              len(greeting['non_relocation_difference_offsets'])),
                             ('transport', 414, False, 34))
        self.assertEqual(coverage['totals']['node115']['relocation_qualified_windows'],
                         len(coverage['windows']) - len(failed))
        self.assertEqual(coverage['totals']['node115']['windows'], len(dep_rows) + len(fp_rows))
        self.assertEqual(coverage['totals']['node115']['bytes'], dep_bytes + fp_bytes)
        self.assertEqual(sum(row['windows'] for row in coverage['components'].values()), len(fp_rows))
        self.assertEqual(sum(row['bytes'] for row in coverage['components'].values()), fp_bytes)

    def test_wrong_owner_target_and_changed_evidence_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root, registry = self.stage_registry(folder)
            components = copy.deepcopy(self.components)
            first_owner = registry['windows'][0]['component']
            next(c for c in components if c['id'] == first_owner)['artifact'] = 'node94'
            with self.assertRaisesRegex(ValueError, 'belongs to another target'):
                byte_progress.load_coverage(root, 'research/byte-windows.json', components)
            evidence = next(iter(registry['evidence_sha256']))
            with (root / evidence).open('ab') as stream:
                stream.write(b'corruption')
            with self.assertRaisesRegex(ValueError, 'Byte evidence digest changed'):
                byte_progress.load_coverage(root, 'research/byte-windows.json', self.components)

    def test_rustc_195_std_windows_are_relocation_qualified_dependencies(self):
        coverage = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', self.components)
        rows = [r for r in coverage['windows'] if r['id'].startswith('node115-std-')]
        # The constants CGU calls std::env::home_dir through GOT slot 0x64e2410.
        home, = [r for r in rows if r['start'] == 0x5c9abb0]
        self.assertEqual((home['dependency'], home['bytes']), ('rust-std', 490))
        # 447 raw-equal bytes when it was compared; a relocation fill of the row (rust-std wave) can only raise it.
        self.assertGreaterEqual(home['raw_equal_bytes'], 447)
        # Later sysroot links add node115-std- windows (325 at 5cb229b14d); none may be lost.
        self.assertGreaterEqual(len(rows), 306)
        # The old ParseIntError candidate shares the opcodes but selects gossip strings.
        reject, = [r for r in coverage['windows'] if r['start'] == 0x5aabaf0]
        self.assertEqual((reject['id'], reject['end'], reject['component']),
                         ('node115-peer-reject-display-5aabaf0', 0x5aabb18, 'node-runtime'))
        self.assertNotIn('dependency', reject)
        self.assertTrue(reject['relocation_qualified'])
        self.assertTrue(all(r['relocation_qualified'] for r in rows))
        self.assertEqual({r['dependency'] for r in rows},
                         {'rust-core', 'rust-std', 'rust-alloc', 'compiler-builtins'})
        # Identical unlinked panic implementations use different messages.
        panic = ROOT / 'research/work-items/RE-002-node115-std-panic-alias-link'
        aliases = json.loads((panic / 'linked-comparison.json').read_bytes())['records']
        self.assertEqual([len(m['aliases']) for m in aliases], [2, 1, 1])
        by_id = {r['id']: r for r in rows}
        for m in aliases:
            row = by_id[m['id']]
            self.assertTrue(row['raw_equal'])
            self.assertEqual(row['prior_candidate']['source']['body_sha256'], m['source_sha256'])
            self.assertEqual(row['source']['body_sha256'], m['sha256'])
            self.assertEqual(row['dependency'], 'rust-std' if row['start'] == 0x5c9d1a0 else 'rust-core')
            self.assertEqual(row['prior_candidate']['dependency'], 'rust-core')
            for symbol in m['aliases']:
                self.assertIn(symbol, row['label'])
        remainder, = [r for r in rows if r['start'] == 0x63efd70]
        self.assertTrue(remainder['raw_equal'])
        self.assertEqual(remainder['bytes'], 197)

    def test_plt32_and_displaced_pc32_fields_mask_only_their_four_bytes(self):
        for field in ({'offset': 4, 'width': 4, 'kind': 4, 'addend': -4},
                      {'offset': 4, 'width': 4, 'kind': 2, 'addend': 52}):
            with self.subTest(field=field):
                row = byte_progress.compare(b'abcd0000', b'abcd1234', [field])
                self.assertEqual(row['relocation_bytes'], 4)
                self.assertTrue(row['relocation_qualified'])
                changed = byte_progress.compare(b'xbcd0000', b'abcd1234', [field])
                self.assertFalse(changed['relocation_qualified'])
        for field in ({'offset': 4, 'width': 4, 'kind': 1, 'addend': 0},
                      {'offset': 4, 'width': 4, 'kind': 2, 'addend': None},
                      {'offset': 4, 'width': 8, 'kind': 4, 'addend': -4}):
            with self.subTest(field=field), self.assertRaises(ValueError):
                byte_progress.compare(b'abcd0000', b'abcd1234', [field])

    def test_vendored_crate_windows_are_own_crate_dependencies(self):
        coverage = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', self.components)
        rows = [r for r in coverage['windows'] if r['id'].startswith('node115-vendor-')]
        rust = [r for r in rows if r['dependency'] == 'vendored-crates']
        native = [r for r in rows if r['dependency'] == 'native-libraries']
        self.assertEqual((len(rust), sum(r['bytes'] for r in rust)), (308, 153308))
        self.assertEqual((len(native), sum(r['bytes'] for r in native)), (7265, 5053810))
        drop, = [r for r in rows if r['dependency'] == 'rust-core']
        self.assertEqual((drop['id'], drop['bytes']), ('node115-vendor-5d00260', 125))
        self.assertTrue(drop['raw_equal'])
        self.assertEqual(drop['prior_candidate']['dependency'], 'vendored-crates')
        self.assertEqual(len(rust) + len(native) + 1, len(rows))
        self.assertTrue(all(r['relocation_qualified'] for r in rows))
        self.assertTrue(all('dependency' in r for r in rows))
        fp_rows = [r for r in coverage['windows'] if 'dependency' not in r]
        self.assertEqual(sum(row['windows'] for row in coverage['components'].values()), len(fp_rows))
    def test_relocation_field_rejections_cannot_widen_credit(self):
        field = {'offset': 4, 'width': 4, 'kind': 2, 'addend': -4}
        cases = ([field, {**field, 'offset': 6}],          # overlapping fields
                 [{**field, 'offset': 5}],                 # runs past the end
                 [{**field, 'offset': -1}],                # negative offset
                 [{**field, 'addend': True}],              # bool is not an integer addend
                 [{**field, 'kind': 24}], [{**field, 'kind': 26}],
                 [{**field, 'offset': 0}, field])          # every byte masked
        for fields in cases:
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                byte_progress.compare(b'abcd0000', b'abcd1234', fields)

    def test_census_relocation_pointer_must_name_the_window_record(self):
        with tempfile.TemporaryDirectory() as folder:
            root, registry = self.stage_registry(folder)
            # A shard may start with a single-record packet. Find two
            # different records sharing one census regardless of shard order.
            seen = {}
            for second in registry['windows']:
                ref = second.get('relocations') or {}
                pointer = ref.get('pointer', [])
                if len(pointer) != 3 or pointer[::2] != ['records', 'relocations']:
                    continue
                first = seen.setdefault(ref['path'], second)
                if first['relocations']['pointer'] != pointer:
                    break
            else:
                self.fail('No two distinct records in one relocation census')
            first['relocations'] = dict(second['relocations'])
            (root / 'research/byte-windows.json').write_text(json.dumps(registry, sort_keys=True))
            with self.assertRaisesRegex(ValueError, 'Relocation record belongs to another window'):
                byte_progress.load_coverage(root, 'research/byte-windows.json', self.components)

    def test_gotpcrelx_relaxation_requires_the_exact_psabi_rewrite(self):
        mov = b'\x48\x8b\x05\x00\x00\x00\x00\x90'
        lea = b'\x48\x8d\x05\x11\x22\x33\x44\x90'
        row = {'offset': 3, 'width': 4, 'kind': 42, 'addend': -4, 'relaxation': 'gotpcrelx-mov-lea'}
        result = byte_progress.compare(mov, lea, [row])
        self.assertTrue(result['relocation_qualified'])
        self.assertFalse(result['raw_equal'])
        self.assertEqual(result['relocation_bytes'], 5)  # field plus the rewritten opcode
        untagged = {k: v for k, v in row.items() if k != 'relaxation'}
        self.assertFalse(byte_progress.compare(mov, lea, [untagged])['relocation_qualified'])
        call = b'\xff\x15\x00\x00\x00\x00\x90'
        relaxed_call = b'\x67\xe8\x01\x02\x03\x04\x90'
        self.assertTrue(byte_progress.compare(call, relaxed_call, [
            {'offset': 2, 'width': 4, 'kind': 41, 'addend': -4, 'relaxation': 'gotpcrelx-call'}])['relocation_qualified'])
        changed_modrm = b'\x48\x8d\x0d\x11\x22\x33\x44\x90'
        for source, target, bad in ((mov, lea, {**row, 'kind': 9}),          # not a GOTPCRELX site
                                    (mov, lea, {**row, 'relaxation': 'x'}),  # unknown rewrite
                                    (mov, lea, {**row, 'relaxation': 'gotpcrelx-call'}),
                                    (lea, lea, row),                          # source is not mov
                                    (mov, mov, row)):                         # target not relaxed
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                byte_progress.compare(source, target, [bad])
        with self.assertRaises(ValueError):  # the ModRM is not part of the rewrite
            byte_progress.compare(mov, changed_modrm, [row])
        not_rip = b'\x48\x8b\x44\x00\x00\x00\x00\x90'
        with self.assertRaises(ValueError):  # mov reg,[rax+rax] is not a GOT load
            byte_progress.compare(not_rip, b'\x48\x8d\x44\x00\x00\x00\x00\x90', [row])
        with self.assertRaises(ValueError):  # call relaxation is a kind-41 site only
            byte_progress.compare(call, relaxed_call, [
                {'offset': 2, 'width': 4, 'kind': 42, 'addend': -4, 'relaxation': 'gotpcrelx-call'}])

    def test_census_relaxed_match_uses_the_comparator_rule(self):
        sys.path.insert(0, str(ROOT / 'research/work-items/RE-002-node115-std-census'))
        sys.path.insert(0, str(ROOT / 'research/work-items/RE-002-node115-vendor-census'))
        import vendor_census
        self.assertIs(vendor_census.RELAXATIONS, byte_progress.RELAXATIONS)
        mov = b'\x48\x8b\x05\x00\x00\x00\x00\x90'
        lea = b'\x48\x8d\x05\x11\x22\x33\x44\x90'
        mask = set(range(3, 7))
        self.assertEqual(vendor_census.relaxed_match(mov, lea, [(3, 42, -4)], mask), {3: 'gotpcrelx-mov-lea'})
        self.assertIsNone(vendor_census.relaxed_match(mov, lea, [(3, 9, -4)], mask))           # not GOTPCRELX
        self.assertIsNone(vendor_census.relaxed_match(mov, lea[:-1] + b'\x91', [(3, 42, -4)], mask))
        self.assertIsNone(vendor_census.relaxed_match(mov, lea, [(3, 42, -4)], mask | {1}))    # overlap

    def test_sharded_registry_merges_shards_and_inline_and_rejects_bad_shards(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            base = byte_progress.load_registry(ROOT, 'research/byte-windows.json')
            sample = base['windows'][:2]
            (root / 'research/byte-windows').mkdir(parents=True)
            (root / 'research/byte-windows/s1.json').write_text(
                json.dumps({'schema_version': 1, 'windows': [sample[0]]}, sort_keys=True))
            index = {k: v for k, v in base.items() if k != 'windows'}
            index['shards'] = ['research/byte-windows/s1.json']
            index['windows'] = [sample[1]]
            (root / 'research/byte-windows.json').write_text(json.dumps(index, sort_keys=True))
            loaded = byte_progress.load_registry(root, 'research/byte-windows.json')
            self.assertEqual([w['id'] for w in loaded['windows']], [sample[0]['id'], sample[1]['id']])
            self.assertNotIn('shards', loaded)
            # Duplicate shard rejected
            index['shards'] = ['research/byte-windows/s1.json', 'research/byte-windows/s1.json']
            (root / 'research/byte-windows.json').write_text(json.dumps(index, sort_keys=True))
            with self.assertRaisesRegex(ValueError, 'Duplicate shard'):
                byte_progress.load_registry(root, 'research/byte-windows.json')
            # Missing shard rejected
            index['shards'] = ['research/byte-windows/missing.json']
            (root / 'research/byte-windows.json').write_text(json.dumps(index, sort_keys=True))
            with self.assertRaisesRegex(ValueError, 'Missing/external byte evidence'):
                byte_progress.load_registry(root, 'research/byte-windows.json')
            # Path traversal outside root rejected
            index['shards'] = ['../outside.json']
            (root / 'research/byte-windows.json').write_text(json.dumps(index, sort_keys=True))
            with self.assertRaisesRegex(ValueError, 'Missing/external byte evidence'):
                byte_progress.load_registry(root, 'research/byte-windows.json')

    def test_multi_copy_windows_are_native_and_fully_explained(self):
        census = json.loads((ROOT / 'research/work-items/RE-002-node115-vendor-census/census.json').read_text())
        multi = [r for r in census['records'] if r.get('identical_copies')]
        self.assertTrue(multi)
        self.assertTrue(all(r['native'] for r in multi))
        self.assertTrue(all(r['distinct_functions_explaining_copies'] >= r['identical_copies'] for r in multi))
        self.assertTrue(all(r['end'] - r['start'] >= 64 and r['identical_copies'] <= 32 for r in multi))
        by_body = {}
        for r in multi:
            by_body.setdefault(r['source_body_sha256'], set()).add(r['start'])
        self.assertTrue(all(len(v) >= 2 for v in by_body.values()))


if __name__ == '__main__':
    unittest.main()
