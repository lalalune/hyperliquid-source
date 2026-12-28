"""Verification and negative controls for RE-001-node115-first-party-wave4-consolidation."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-first-party-wave4-consolidation'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def _load():
    spec = importlib.util.spec_from_file_location('fp_w4_consolidate_115', PACKET / 'consolidate.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FirstPartyWave4Consolidation115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self.census = json.loads((PACKET / 'census.json').read_text())
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']

    def test_packet_verifies_and_manifest(self):
        self.mod.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-first-party-wave4-consolidation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'consolidate.py'])
        lines = [l for l in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 4)
        for line in lines:
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_registry_rows_keep_crate_attribution_and_are_disjoint(self):
        cov = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', self.components)
        rows = [r for r in cov['windows'] if r['id'].startswith('node115-fp-w4-')]
        self.assertEqual((len(rows), sum(r['bytes'] for r in rows)), (511, 116064))
        p = PACKET.parent / 'RE-002-node115-constants-cgu-ownership'
        ownership = json.loads((p / 'ownership.json').read_bytes())
        entries = {r['id']: r for r in ownership['records']}
        self.assertEqual(len(entries), 22)
        deps = [r for r in rows if 'dependency' in r]
        expected = {i for i, r in entries.items() if r['dependency']}
        # RE-015-node115-constants-cgu-order identified these additional library
        # instances by symbol. Its third Expected::fmt (0x17785d0) is Wave 3.
        owners = {
            0x1772f80: 'rust-alloc', 0x1777fb0: 'rust-alloc',
            0x1774bf0: 'rust-std', 0x1774c80: 'rust-std',
            0x1778590: 'rust-core', 0x1778840: 'rust-core',
            0x1774c60: 'vendored-crates', 0x17785b0: 'vendored-crates',
            0x1774e40: 'vendored-crates',
        }
        cgu = [r for r in deps if r['start'] in owners]
        self.assertEqual({r['start']: r['dependency'] for r in cgu}, owners)
        self.assertEqual((len(cgu), sum(r['bytes'] for r in cgu)), (9, 1001))
        census = {r['start']: r for r in self.census['records']}
        for row in cgu:
            source = census[row['start']]
            self.assertEqual(row['id'], f"node115-fp-w4-{row['start']:x}")
            self.assertEqual(row['component'], 'constants')
            self.assertEqual(row['end'], source['end'])
            self.assertEqual(row['target_body_sha256'], source['target_body_sha256'])
            self.assertEqual(row['prior_candidate']['source']['body_sha256'], source['source_body_sha256'])
            self.assertTrue(row['raw_equal'])
            self.assertIsNone(row['relocations'])
        # RE-005-node115-serialization-codec-closure/owner_review.py: core Debug bodies compiled
        # in the bincode-fork unit. The fork's own error types stay first-party.
        fork_core = {0x1607c70, 0x1607e10, 0x1607fc0, 0x1608170, 0x1608320, 0x1608340, 0x1608670,
                     0x16090f0, 0x1609310, 0x1609330, 0x1609490, 0x1609640, 0x1609850}
        self.assertEqual({r['start']: (r['component'], r['dependency']) for r in deps if r['start'] in fork_core},
                         {start: ('serialization', 'rust-core') for start in fork_core})
        # RE-011-i3922-evm-rpc-server-macro (README, "Owner fix"): the AccountOverride
        # field visitor is alloy code. Its window keeps this census's body as prior_candidate.
        moved = {0x2745310: ('foundation', 'vendored-crates', 'vendored-crates:alloy_rpc_types_eth')}
        alloy = {r['start']: r for r in deps if r['start'] in moved}
        self.assertEqual({s: (r['component'], r['dependency'], r['dependency_identity'])
                          for s, r in alloy.items()}, moved)
        for start, row in alloy.items():
            self.assertEqual(row['id'], f'node115-fp-w4-{start:x}')
            self.assertEqual(row['prior_candidate']['source']['body_sha256'],
                             census[start]['source_body_sha256'])
            self.assertEqual(row['target_body_sha256'], census[start]['target_body_sha256'])
        # RE-009-i3910-db-markers attributed three write-error formatters
        # to rmp. The final placements must retain the Wave 4 object bytes.
        report = PACKET.parent / 'RE-009-i3910-marker-errors' / 'records.json'
        errors = {r['start']: r for r in json.loads(report.read_bytes())['records']}
        self.assertEqual(set(errors), {0x25eaba0, 0x3d525a0, 0x57d0ec0})
        markers = {r['start']: r for r in deps if r['start'] in errors}
        self.assertEqual(markers.keys(), errors.keys())
        for start, row in markers.items():
            proof = errors[start]
            self.assertEqual((row['component'], row['dependency']), ('foundation', 'vendored-crates'))
            self.assertEqual(row['id'], proof['id'])
            self.assertEqual(proof['raw_source_sha256'], census[start]['source_body_sha256'])
            self.assertEqual(proof['source_body_sha256'], row['source']['body_sha256'])
            self.assertEqual(row['target_body_sha256'], census[start]['target_body_sha256'])
            self.assertEqual((len(proof['fields']), proof['equal_after']), (9, 326))
            self.assertTrue(row['raw_equal'])
            self.assertIsNone(row['relocations'])
        original_deps = [r for r in deps if r['start'] not in owners and r['start'] not in fork_core
                         and r['start'] not in moved and r['start'] not in markers]
        self.assertEqual({r['id'] for r in original_deps}, expected | {'node115-fp-w4-1609960'})
        drop, = [r for r in deps if r['id'] == 'node115-fp-w4-1609960']
        self.assertEqual((drop['component'], drop['dependency'], drop['bytes']), ('serialization', 'rust-core', 209))
        packet = PACKET.parent / 'RE-002-node115-bincode-io-error-link'
        rec, = json.loads((packet / 'linked-comparison.json').read_bytes())['records']
        self.assertEqual(rec['source_sha256'], drop['prior_candidate']['source']['body_sha256'])
        self.assertEqual(rec['sha256'], drop['target_body_sha256'])
        self.assertNotIn('dependency', drop['prior_candidate'])
        self.assertEqual((len(original_deps), sum(r['bytes'] for r in original_deps)), (18, 9332))
        self.assertEqual(sum(r['raw_equal'] for r in original_deps), 18)
        self.assertEqual(sum(r['dependency'] == 'rust-core' for r in original_deps), 6)
        self.assertEqual(sum(r['dependency'] == 'vendored-crates' for r in original_deps), 12)
        for row in rows:
            if row['id'] not in entries:
                continue
            source = entries[row['id']]
            self.assertEqual(row['component'], 'constants')
            self.assertEqual(row.get('dependency'), source['dependency'])
            self.assertEqual(row['target_body_sha256'], source['target_body_sha256'])
            self.assertEqual(row['start'], source['start'])
            self.assertEqual(row['end'], source['end'])
            original = row.get('prior_candidate', row)
            if row['source_kind'] == 'Rust JSON constants readers':
                self.assertIn(row['start'], (0x1773070, 0x17771b0))
                self.assertTrue(row['raw_equal'])
                self.assertTrue(original['relocations'])
                original = original['prior_candidate']
            self.assertEqual(original['source']['body_sha256'], source['source_sha256'])
            self.assertEqual(source['owner'] == 'global_constants', 'dependency' not in row)
        promoted = [r for r in deps if r['source_kind'] == 'Rust constants JSON methods']
        self.assertEqual((len(promoted), sum(r['bytes'] for r in promoted)), (10, 4432))
        self.assertTrue(all(r['raw_equal'] and not r['relocation_bytes'] for r in promoted))
        placed = {r['id']: r for r in promoted}
        count = controls = 0
        for family in ('numbers', 'errors'):
            packet = PACKET.parent / f'RE-002-node115-constants-json-{family}-link'
            report = json.loads((packet / 'linked-comparison.json').read_bytes())
            for item in report['records']:
                row = placed.pop(item['id'])
                self.assertEqual(item['sha256'], row['target_body_sha256'])
                self.assertEqual(item['source_sha256'], row['prior_candidate']['source']['body_sha256'])
                self.assertEqual(item['source_corruptions'], row['bytes'])
                count += len(item['fields'])
                controls += item['wrong_binding_mismatches']
        self.assertFalse(placed)
        self.assertEqual(count, 80)
        self.assertGreater(controls, 0)
        self.assertTrue(all(r['relocation_qualified'] for r in rows))
        # The new diagnostics reuse the exact wave 4 object bytes before linking.
        packet = PACKET.parent / 'RE-001-node115-violation-link'
        report = json.loads((packet / 'comparison.json').read_bytes())
        bound = {int(r['start'], 16): r for r in report['records']}
        linked = [r for r in rows if r['start'] in bound]
        self.assertEqual((len(linked), sum(r['bytes'] for r in linked)), (16, 3312))
        for row in linked:
            match = bound[row['start']]
            self.assertTrue(row['raw_equal'])
            self.assertIsNone(row['relocations'])
            self.assertEqual(row['source']['body_sha256'], match['linked_sha256'])
            self.assertEqual(row['prior_candidate']['source']['body_sha256'], match['source_sha256'])
            self.assertTrue(match['wrong_mismatches'])
        other = [(r['start'], r['end']) for r in cov['windows'] if not r['id'].startswith('node115-fp-w4-')]
        for r in rows:
            for a, b in other:
                self.assertTrue(r['end'] <= a or r['start'] >= b, hex(r['start']))

    def test_io_error_imports_match_the_constants_body(self):
        packet = PACKET.parent / 'RE-002-node115-rmp-cleanup-link'
        proof = json.loads((packet / 'linked-comparison.json').read_bytes())
        db = byte_progress.load_registry(ROOT)
        row, = [r for r in db['windows'] if r['id'] == 'node115-fp-w4-1778770']
        link = proof['io_by_value'][str(row['start'])]
        self.assertEqual(row['dependency'], 'rust-core')
        self.assertEqual(row['component'], 'constants')
        self.assertIsNone(row['relocations'])
        self.assertEqual(link['source_sha256'], row['prior_candidate']['source']['body_sha256'])
        self.assertEqual(link['sha256'], row['source']['body_sha256'])
        self.assertEqual((link['length'], len(link['imports'])), (206, 5))
        original = row['prior_candidate']['source']
        off = original['offset']
        body = bytearray((ROOT / original['path']).read_bytes()[off:off+206])
        for key, dest in link['imports'].items():
            j = int(key)
            self.assertEqual(body[j:j+4], bytes(4))
            body[j:j+4] = (dest-row['start']-j-4).to_bytes(4, 'little', signed=True)
        self.assertEqual(hashlib.sha256(body).hexdigest(), row['target_body_sha256'])
        body[104] ^= 1
        self.assertNotEqual(hashlib.sha256(body).hexdigest(), row['target_body_sha256'])

    def test_negative_control_byte_mutation(self):
        bodies = (PACKET / 'bodies.bin').read_bytes()
        rec = self.census['records'][0]
        src = bodies[rec['source_offset']:rec['source_offset'] + rec['bytes']]
        masked = set()
        for r in rec['relocations']:
            masked.update(range(r['offset'], r['offset'] + r['width']))
        i = next(k for k in range(len(src)) if k not in masked)
        mut = bytearray(src)
        mut[i] ^= 0xff
        self.assertFalse(byte_progress.compare(bytes(mut), src, rec['relocations'])['relocation_qualified'])


if __name__ == '__main__':
    unittest.main()
