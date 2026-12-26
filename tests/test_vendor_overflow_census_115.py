"""Verification and negative controls for RE-002-node115-vendor-overflow-census."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-vendor-overflow-census'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def _load_census_mod():
    spec = importlib.util.spec_from_file_location('vendor_ovf_census_115', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class VendorOverflowCensus115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_census_mod()
        self.census = json.loads((PACKET / 'census.json').read_text())
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']

    def test_packet_verifies_against_node115_and_manifest(self):
        self.mod.verify()
        manifest_lines = [
            line.strip()
            for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()
            if line.strip()
        ]
        self.assertEqual({line.split("  ", 1)[1] for line in manifest_lines}, {'README.md', 'bodies.bin', 'census.json', 'census.py', 'extra/Cargo.lock', 'extra/Cargo.toml', 'hyper1416/Cargo.lock', 'hyper1416/Cargo.toml', 'licenses.json'})
        for line in manifest_lines:
            digest, rel_path = line.split('  ', 1)
            actual = hashlib.sha256((PACKET / rel_path).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f'digest mismatch for {rel_path}')

    def test_windows_registered_strictly_as_vendored_crates_dependencies(self):
        coverage = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', self.components)
        rows = [r for r in coverage['windows'] if r['id'].startswith('node115-ovf-vendor-')]
        self.assertEqual(len(rows), 237)
        self.assertEqual(sum(r['bytes'] for r in rows), 183902)
        # Later layout links of the alloy-trie callers also equal every byte of these rows.
        linked = [r for r in rows if '/RE-002-node115-tokio-alloy-trie-' in r['evidence']]
        for row in linked:
            self.assertTrue(row['raw_equal'])
            self.assertIsNone(row.get('relocations'))
            self.assertNotEqual(row['prior_candidate']['source']['body_sha256'], row['source']['body_sha256'])
        self.assertEqual(sum(int(r['raw_equal']) for r in rows), 128 + len(linked))
        bound = {}
        for name in (
            'json-read-positions-link',
            'tokio-semaphore-link',
            'tokio-builder-link',
            'tokio-scheduler-link',
            'p256-keccak-sha2-link',
            'k256-link',
            'curve25519-link',
            'revm-crypto-link',
            'aurora-modexp-link',
            'revm-pairing-link',
            'zmij-source-link',
            'rust-decimal-arithmetic-link',
            'json-raw-parser-link',
            'signal-registration-link',
            'url-source-link',
            'blake3-rust-link',
            'bytes-block-link',
            'tokio-runtime-link',
            'parking-lot-link',
            'tokio-timer-link',
            'unicode-width-link',
            'memchr-link',
            'primitive-types-link',
            'const-codecs-link',
            'crossbeam-epoch-link',
            'sysinfo-start-link',
        ):
            link = PACKET.parent / ('RE-002-node115-' + name) / 'linked-comparison.json'
            for match in json.loads(link.read_bytes())['records']:
                if match['id'] == 'node115-ovf-vendor-168d230':
                    # The original census matched this body before placement.
                    self.assertEqual(match['unlinked_sha256'], match['sha256'])
                    continue
                self.assertNotIn(match['id'], bound)
                bound[match['id']] = match['sha256']
        reader = PACKET.parent / 'RE-002-node115-serde-json-reader-link' / 'linked-comparison.json'
        reports = json.loads(reader.read_bytes())['records']
        direct = [m for m in reports if all(f['basis'] == 'direct' for f in m['fields'])]
        self.assertEqual((len(direct), sum(m['length'] for m in direct)), (4, 1315))
        for match in direct:
            self.assertEqual(match['direct_raw_equal_bytes'], match['length'])
            self.assertEqual(match['control_mismatches'], len(match['fields']))
            self.assertNotIn(match['id'], bound)
            bound[match['id']] = match['sha256']
        trials = {m['id'] for m in reports if m not in direct}
        self.assertTrue(trials.isdisjoint(bound))
        reserve = PACKET.parent / 'RE-002-node115-serde-json-reserve-link' / 'linked-comparison.json'
        proof = json.loads(reserve.read_bytes())
        readers = [m for m in proof['records'] if m['id'].startswith('node115-ovf-vendor-')]
        self.assertEqual({m['id'] for m in readers}, trials)
        self.assertEqual(len(proof['reserve']['candidates']), 35)
        self.assertEqual(proof['reserve']['anchor'], 0x5c51d70)
        calls = [f for m in readers for f in m['fields'] if f['role'] == 'reserve']
        self.assertEqual(len(calls), 11)
        self.assertEqual({f['destination'] for f in calls}, {proof['reserve']['helper']})
        for match in readers:
            self.assertTrue(all(f['basis'] == 'direct' for f in match['fields']))
            self.assertEqual(match['direct_raw_equal_bytes'], match['length'])
            bound[match['id']] = match['sha256']
        dispatch = PACKET.parent / 'RE-002-node115-tokio-multi-dispatch-link' / 'linked-comparison.json'
        cleanup, = [m for m in json.loads(dispatch.read_bytes())['records'] if m['status'] == 'upgrade']
        self.assertEqual((cleanup['id'], cleanup['start'], cleanup['length']),
                         ('node115-ovf-vendor-2aa40e0', 0x2aa40e0, 66))
        original, = [r['prior_candidate'] for r in rows if r['id'] == cleanup['id']]
        self.assertEqual(original['source']['body_sha256'], cleanup['unlinked_sha256'])
        self.assertEqual(cleanup['prior_sha256'], cleanup['unlinked_sha256'])
        self.assertNotIn(cleanup['id'], bound)
        bound[cleanup['id']] = cleanup['sha256']
        placed = [r for r in rows if r['id'] in bound]
        self.assertEqual(len(placed), 120)
        for row in placed:
            self.assertTrue(row['raw_equal'])
            self.assertEqual(row['source']['body_sha256'], bound[row['id']])
            self.assertNotEqual(row['prior_candidate']['source']['body_sha256'], bound[row['id']])
        self.assertEqual(sum(r['raw_equal'] for r in rows if r['id'] not in bound), 8 + len(linked))
        self.assertTrue(all(r['relocation_qualified'] for r in rows))
        self.assertTrue(all(r.get('dependency') == 'vendored-crates' for r in rows))
        self.assertTrue(all(r['component'] == 'foundation' for r in rows))
        # Must never award first-party credit or overlap other node115 windows.
        other = [(r['start'], r['end']) for r in coverage['windows'] if not r['id'].startswith('node115-ovf-vendor-')]
        for r in rows:
            for a, b in other:
                self.assertTrue(r['end'] <= a or r['start'] >= b, f"overlap at {hex(r['start'])}")

    def test_own_crate_and_license_gates(self):
        licenses = json.loads((PACKET / 'licenses.json').read_text())
        self.assertEqual(set(licenses.keys()), set(self.census['lock_packages'].keys()))
        for rec in self.census['records']:
            self.assertFalse(rec['native'])
            self.assertTrue(self.mod.own_crate_symbol(rec['crate'], rec['symbol']))
            self.assertGreaterEqual(rec['end'] - rec['start'], 32)
        # Negative controls on own_crate_symbol filter.
        self.assertFalse(self.mod.own_crate_symbol('revm-precompile', '_ZN4k25610arithmetic4test17h0123456789abcdefE'))
        self.assertFalse(self.mod.own_crate_symbol('tokio', '_ZN4core3ptr13drop_in_place17h0123456789abcdefE'))
        self.assertTrue(self.mod.own_crate_symbol('revm-precompile', '_ZN15revm_precompile3sec17h0123456789abcdefE'))

    def test_negative_control_byte_mutation_breaks_qualification(self):
        bodies = (PACKET / 'bodies.bin').read_bytes()
        rec = self.census['records'][0]
        n = rec['end'] - rec['start']
        src = bodies[rec['source_offset']:rec['source_offset'] + n]
        masked = set()
        for rel in rec['relocations']:
            masked.update(range(rel['offset'], rel['offset'] + rel['width']))
        unmasked_idx = next(i for i in range(n) if i not in masked)
        mutated = bytearray(src)
        mutated[unmasked_idx] ^= 0xff
        res = byte_progress.compare(bytes(mutated), src, rec['relocations'])
        self.assertFalse(res['relocation_qualified'])


if __name__ == '__main__':
    unittest.main()
