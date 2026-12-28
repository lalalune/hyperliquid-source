"""Verification and negative controls for RE-002-node115-thinlto-wave2-census."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-thinlto-wave2-census'
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'tests'))
import byte_progress  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


def _load():
    spec = importlib.util.spec_from_file_location('thinlto_w2_census_115', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ThinLtoWave2Census115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self.census = json.loads((PACKET / 'census.json').read_text())
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']

    def test_packet_verifies_against_node115_and_manifest(self):
        self.mod.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-thinlto-wave2-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'w2a/Cargo.lock', 'w2a/Cargo.toml', 'w2a/src/main.rs', 'w2b/Cargo.lock', 'w2b/Cargo.toml', 'w2b/src/main.rs'])
        lines = [l.strip() for l in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_windows_registered_strictly_as_dependencies(self):
        cov = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', self.components)
        rows = [r for r in cov['windows'] if r['id'].startswith('node115-w2-thinlto-')]
        self.assertEqual((len(rows), sum(r['bytes'] for r in rows)), (869, 583475))
        # The ordered writer can be the original census row or its exact
        # seven-call placement, including the full original candidate.
        writer, = [r for r in rows if r['id'] == 'node115-w2-thinlto-2935e30']
        packet = PACKET.parent / 'RE-005-node115-i3907-step2-b'
        candidate = (packet / 'candidate.json').read_bytes()
        self.assertEqual(hashlib.sha256(candidate).hexdigest(),
                         '58d62fb2126916ba4b9de510788080a436ab191bbf1a140bc0c8dc5566820024')
        linked, = json.loads(candidate)['windows']
        ordered = writer['evidence'] == linked['evidence']
        expected = linked if ordered else linked['prior_candidate']
        self.assertEqual({k: writer[k] for k in expected}, expected)
        self.assertEqual(writer['raw_equal_bytes'], 680 if ordered else 652)
        bound = {linked['id']: linked['target_body_sha256']} if ordered else {}
        for stem, expected in (('hashbrown-thinlto-capacity', 7), ('hashbrown-thinlto-foldhash', 1),
                               ('hashbrown-thinlto-inserts', 6), ('hashbrown-rate-hashes', 1),
                               ('hashbrown-siphash-callers', 1), ('json-slice-lookahead', 1),
                               ('tokio-connect-mio', 1), ('tokio-poll-write-buf', 3),
                               ('tokio-hyper-h2-writes', 3), ('tokio-native-tls-contexts', 2),
                               ('tokio-tls-handshake-futures', 1), ('tokio-tls-connector-drops', 2),
                               ('tokio-native-tls-connector', 2), ('tokio-openssl-handshake-paths', 3),
                               ('tokio-dns-response-drops', 6)):
            link = PACKET.parent / f'RE-002-node115-{stem}-link/linked-comparison.json'
            matched = [r for r in json.loads(link.read_bytes())['records']
                       if r['id'].startswith('node115-w2-thinlto-')]
            self.assertEqual(len(matched), expected)
            for match in matched:
                self.assertNotIn(match['id'], bound)
                bound[match['id']] = match['sha256']
        for name in (
            'tokio-mpsc-thinlto-link',
            'tokio-paired-thinlto-link',
            'tokio-binding-thinlto-link',
            'tokio-output-link',
            'hashbrown-log4rs-map-link',
            'hashbrown-wave2-drop-link',
            'json-error-path-link',
            'json-result-thinlto-link',
            'json-unplaced-thinlto-link',
            'tokio-semaphore-link',
            'json-error-adapters-link',
            'tokio-driver-link',
            'tokio-scheduler-link',
            'tokio-worker-link',
            'rayon-link',
            'crossbeam-epoch-link',
            'std-files-link',
            'clap-alloc-roles-link',
            'clap-core-dispatch-link',
            'clap-parser-data-link',
            'clap-drop-runs-link',
            'clap-vendor-dispatch-link',
            'clap-help-link',
            'clap-drift-roles-link',
            'clap-quicksort-link',
            'clap-parser-bindings-link',
            'clap-matcher-pairs-link',
            'clap-helper-references-link',
            'clap-hashbrown-reserve-link',
            'sysinfo-start-link',
            'sysinfo-process-link',
            'sysinfo-system-link',
            'sysinfo-hashbrown-link',
            'sysinfo-pool-link',
            'sysinfo-bridge-link',
            'tokio-harness-link',
            'signal-registration-link',
            'sysinfo-walk-link',
            'sysinfo-disk-link',
            'sysinfo-threadpool-link',
            'clap-default-errors-link',
            'clap-argmatches-drop-link',
            'clap-stdout-vtables-link',
            'clap-display-and-btree-link',
            'clap-sort-slot-order-link',
            'bytes-location-link',
            'rand-link',
            'vectored-write-link',
            'openssl-connector-link',
            'parking-lot-link',
            'ark-bn254-link',
            'rawvec-layout-link',
            'ark-ec-link',
            'revm-crypto-link',
            'revm-pairing-link',
            'ecdsa-link',
            'thinlto-import-link',
            'location-order-link',
            'ruint-serde-link',
            'ruint-visitor-link',
            'ruint-text-link',
            'rawvec-neighbors-link',
            'tracing-subscriber-link',
            'kzg-ark-link',
            'primeorder-link',
            'url-text-link',
            'median-self-link',
            'rmp-encode-link',
        ):
            link = PACKET.parent / ('RE-002-node115-' + name) / 'linked-comparison.json'
            for match in json.loads(link.read_bytes())['records']:
                self.assertNotIn(match['id'], bound)
                bound[match['id']] = match['sha256']
        slots = PACKET.parent / 'RE-002-node115-thinlto-external-slots-link/linked-comparison.json'
        for match in json.loads(slots.read_bytes())['records']:
            if match['wave'] == 'wave2' and not match['relocations']:
                self.assertNotIn(match['id'], bound)
                self.assertEqual(match['source_body_sha256'], match['target_body_sha256'])
                bound[match['id']] = match['source_body_sha256']
        constants = PACKET.parent / 'RE-002-node115-thinlto-constant-references/linked-comparison.json'
        for match in json.loads(constants.read_bytes())['records']:
            if match['wave'] == 'wave2' and not match['relocations']:
                self.assertNotIn(match['id'], bound)
                self.assertEqual(match['source_body_sha256'], match['target_body_sha256'])
                bound[match['id']] = match['source_body_sha256']
        withdrawn = json.loads((PACKET.parent / 'RE-001-node115-placed-credit-revert/ids.json').read_bytes())
        withdrawn = {r['id'] for r in withdrawn['restored'] + withdrawn['dropped']}
        self.assertTrue(all(r['relocation_qualified'] for r in rows))
        # A later packet may own a row outside those links with a better body.
        # It keeps the row counted here.
        counted = {f'research/work-items/RE-002-node115-{name}' for name in (
            'thinlto-wave2-census/census.json', 'thinlto-external-slots-link/linked-comparison.json',
            'thinlto-constant-references/linked-comparison.json', 'btree-removal-layouts/comparison.json')}
        replaced = ReplacedRows(ROOT, byte_progress.load_registry(ROOT))
        for i, r in enumerate(rows):
            if r['id'] not in bound or r['id'] in withdrawn:
                old = replaced.pinned(r, lambda x: x['evidence'] in counted)
                if old is not r:
                    rows[i] = {**old, **replaced.compare(old)}
        self.assertEqual(sum(int(r['raw_equal']) for r in rows), 441 + ordered)
        placed = [r for r in rows if r['id'] in bound and r['id'] not in withdrawn]
        self.assertEqual(len([r for r in rows if r['id'] in bound and r['id'] in withdrawn]), 32)
        self.assertEqual(len(placed), 410 + ordered)
        for row in placed:
            self.assertTrue(row['raw_equal'])
            self.assertEqual(row['source']['body_sha256'], bound[row['id']])
            self.assertNotEqual(row['prior_candidate']['source']['body_sha256'], bound[row['id']])
        self.assertEqual(sum(r['raw_equal'] for r in rows if r['id'] not in bound), 31)
        self.assertTrue(all(r['relocation_qualified'] for r in rows))
        self.assertEqual(
            {r.get('dependency') for r in rows},
            {'vendored-crates', 'rust-std', 'rust-core', 'rust-alloc'},
        )
        self.assertTrue(all(r['component'] == 'foundation' for r in rows))
        other = [(r['start'], r['end']) for r in cov['windows'] if not r['id'].startswith('node115-w2-thinlto-')]
        for r in rows:
            for a, b in other:
                self.assertTrue(r['end'] <= a or r['start'] >= b, hex(r['start']))

    def test_defining_crate_and_license_gates(self):
        licenses = json.loads((PACKET / 'licenses.json').read_text())
        self.assertEqual(set(licenses.keys()), set(self.census['lock_packages'].keys()))
        for rec in self.census['records']:
            self.assertFalse(rec['native'])
            self.assertGreaterEqual(rec['end'] - rec['start'], 32)
            self.assertNotIn('thinlto_sv', rec['symbol'])
            self.assertNotIn('thinlto_w2', rec['symbol'])
            self.assertEqual(
                self.mod.extract_defining_crate_ident(rec['symbol']),
                rec['crate'].replace('-', '_'),
            )
        self.assertIsNone(self.mod.extract_defining_crate_ident('_ZN11thinlto_w2a4main17h0123456789abcdefE'))
        self.assertEqual(self.mod.extract_defining_crate_ident('_ZN6ark_ff6fields4test17h0123456789abcdefE'), 'ark_ff')

    def test_negative_control_byte_mutation(self):
        bodies = (PACKET / 'bodies.bin').read_bytes()
        rec = self.census['records'][0]
        n = rec['end'] - rec['start']
        src = bodies[rec['source_offset']:rec['source_offset'] + n]
        masked = set()
        for rel in rec['relocations']:
            masked.update(range(rel['offset'], rel['offset'] + rel['width']))
        i = next(k for k in range(n) if k not in masked)
        mut = bytearray(src)
        mut[i] ^= 0xff
        self.assertFalse(byte_progress.compare(bytes(mut), src, rec['relocations'])['relocation_qualified'])


if __name__ == '__main__':
    unittest.main()
