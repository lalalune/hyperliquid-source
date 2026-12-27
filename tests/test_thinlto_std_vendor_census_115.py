"""Verification and negative controls for RE-002-node115-thinlto-std-vendor-census."""
import hashlib
import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-thinlto-std-vendor-census'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def _load_census_mod():
    spec = importlib.util.spec_from_file_location('thinlto_sv_census_115', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ThinLtoStdVendorCensus115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_census_mod()
        self.census = json.loads((PACKET / 'census.json').read_text())
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']

    def test_packet_verifies_against_node115_and_manifest(self):
        self.mod.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-thinlto-std-vendor-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'sv1/Cargo.lock', 'sv1/Cargo.toml', 'sv1/src/main.rs', 'sv2/Cargo.lock', 'sv2/Cargo.toml', 'sv2/src/main.rs'])
        manifest_lines = [
            line.strip()
            for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(manifest_lines), 10)
        for line in manifest_lines:
            digest, rel_path = line.split('  ', 1)
            actual = hashlib.sha256((PACKET / rel_path).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f'digest mismatch for {rel_path}')

    def test_windows_registered_strictly_as_dependencies(self):
        coverage = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', self.components)
        rows = [r for r in coverage['windows'] if r['id'].startswith('node115-thinlto-')]
        self.assertEqual(len(rows), 729)
        self.assertEqual(sum(r['bytes'] for r in rows), 536016)
        # 449 when the packet landed; later relocation fills (for example the dependency waves) only raise it.
        self.assertGreaterEqual(sum(int(r['raw_equal']) for r in rows), 449)
        bound = {}
        for name in (
            'json-content-link',
            'json-error-path-link',
            'tokio-builder-link',
            'tokio-readiness-link',
            'tokio-driver-link',
            'tokio-scheduler-link',
            'tokio-worker-link',
            'rayon-link',
            'crossbeam-epoch-link',
            'std-files-link',
            'std-assert-link',
            'clap-vendor-dispatch-link',
            'clap-help-link',
            'clap-error-methods-link',
            'clap-hashbrown-reserve-link',
            'sysinfo-start-link',
            'sysinfo-process-link',
            'sysinfo-system-link',
            'sysinfo-pool-link',
            'sysinfo-bridge-link',
            'tokio-harness-link',
            'tokio-enter-guard-link',
            'json-error-tables-link',
            'sysinfo-walk-link',
            'sysinfo-disk-link',
            'sysinfo-threadpool-link',
            'clap-flagbuilder-cleanup-link',
            'clap-parser-bindings-link',
            'clap-anyarg-link',
            'const-codecs-link',
            'std-float-link',
            'rand-link',
            'openssl-connector-link',
            'openssl-probe-link',
            'parking-lot-link',
            'percent-parking-link',
            'demangle-layout-link',
            'std-table-link',
            'std-vtable-link',
            'p256-keccak-sha2-link',
            'k256-link',
            'rawvec-layout-link',
            'sysroot-thin-link',
            'aurora-modexp-link',
            'revm-pairing-link',
            'revm-dispatch-link',
            'revm-modexp-link',
            'ecdsa-link',
            'thinlto-import-link',
            'location-order-link',
            'ruint-serde-link',
            'tokio-codec-link',
            'url-source-link',
            'blake3-rust-link',
            'bytes-block-link',
            'tokio-runtime-link',
            'tokio-timer-link',
            'tracing-dispatch-link',
        ):
            link = PACKET.parent / ('RE-002-node115-' + name) / 'linked-comparison.json'
            for match in json.loads(link.read_bytes())['records']:
                self.assertNotIn(match['id'], bound)
                bound[match['id']] = match['sha256']
        integer = PACKET.parent / 'RE-002-node115-json-integer-parsers-link/linked-comparison.json'
        long_integer, = [r for r in json.loads(integer.read_bytes())['records']
                         if r['id'].startswith('node115-thinlto-')]
        self.assertEqual((long_integer['id'], long_integer['length']), ('node115-thinlto-2f1abd0', 979))
        self.assertNotIn(long_integer['id'], bound)
        bound[long_integer['id']] = long_integer['sha256']
        formatter = PACKET.parent / 'RE-001-node115-violation-link' / 'comparison.json'
        pad, = (r for r in json.loads(formatter.read_bytes())['records'] if r['role'] == 'write_str')
        self.assertEqual(pad['start'], '0x1686bd0')
        self.assertNotIn('node115-thinlto-1686bd0', bound)
        bound['node115-thinlto-1686bd0'] = pad['linked_sha256']
        # The sysroot replay also covers four functions already placed above.
        neighbors = PACKET.parent / 'RE-002-node115-thin-sysroot-neighbor-link' / 'linked-comparison.json'
        repeated = set()
        for match in json.loads(neighbors.read_bytes())['records']:
            uid = match['id']
            if uid in bound:
                self.assertEqual(bound[uid], match['sha256'])
                repeated.add(uid)
            bound[uid] = match['sha256']
        self.assertEqual(repeated, {'node115-thinlto-' + suffix for suffix in (
            '1686bd0', '1772ce9', '1772d0f', '5ca6f00')})
        helpers = PACKET.parent / 'RE-002-node115-serde-json-helper-link' / 'linked-comparison.json'
        direct = [m for m in json.loads(helpers.read_bytes())['records']
                  if all(f['basis'] == 'direct' for f in m['fields'])]
        self.assertEqual((len(direct), sum(m['length'] for m in direct)), (16, 2167))
        for match in direct:
            self.assertEqual(match['direct_raw_equal_bytes'], match['length'])
            self.assertNotIn(match['id'], bound)
            bound[match['id']] = match['sha256']
        slots = PACKET.parent / 'RE-002-node115-thinlto-external-slots-link/linked-comparison.json'
        for match in json.loads(slots.read_bytes())['records']:
            if match['wave'] == 'std-vendor' and not match['relocations']:
                self.assertNotIn(match['id'], bound)
                self.assertEqual(match['source_body_sha256'], match['target_body_sha256'])
                bound[match['id']] = match['source_body_sha256']
        constants = PACKET.parent / 'RE-002-node115-thinlto-constant-references/linked-comparison.json'
        for match in json.loads(constants.read_bytes())['records']:
            if match['wave'] == 'std-vendor' and not match['relocations']:
                self.assertNotIn(match['id'], bound)
                self.assertEqual(match['source_body_sha256'], match['target_body_sha256'])
                bound[match['id']] = match['source_body_sha256']
        waker = PACKET.parent / 'RE-002-node115-tokio-mio-waker-link' / 'linked-comparison.json'
        wake, = [r for r in json.loads(waker.read_bytes())['records'] if r['id'].startswith('node115-thinlto-')]
        self.assertEqual((wake['id'], wake['length']), ('node115-thinlto-475aea0', 221))
        self.assertNotIn(wake['id'], bound)
        bound[wake['id']] = wake['sha256']
        # 27ef47270 filled the last relocation fields of two census bodies from
        # compiler relocation records (754/762 and 413/417 raw before). Its log
        # names each linked hash; linked.bin holds the bodies back to back.
        hard = PACKET.parent / 'RE-001-node115-utils-two-word-fastpath' / 'hard-link-relocations'
        pattern = re.compile(r'^(node115-thinlto-[0-9a-f]+) raw [0-9a-f]{64} prior differences '
                             r'\[[0-9, ]+\] linked ([0-9a-f]{64}) equal ([0-9]+)$', re.M)
        upgraded = {m[1]: (m[2], int(m[3])) for m in pattern.finditer((hard / 'offline.log').read_text())}
        self.assertEqual(upgraded, {
            'node115-thinlto-5c9cce0': ('ebd0c5f2fab73461d1f7d97a480b638ba399b7f0cad855bb107f43b05fe8d12f', 762),
            'node115-thinlto-5c81610': ('1bcf6219c80e93af7b8615f87ceac06a47e8742176c7c13270f971ad8e30e4da', 417),
        })
        linked, offset = (hard / 'linked.bin').read_bytes(), 0
        for uid in ('node115-thinlto-5c9cce0', 'node115-thinlto-5c81610'):
            digest, length = upgraded[uid]
            self.assertEqual(hashlib.sha256(linked[offset:offset + length]).hexdigest(), digest)
            self.assertNotIn(uid, bound)
            bound[uid] = digest
            offset += length
        # The vaults validator calls alloc::str::to_lowercase. The second
        # allocation helper in the same build belongs to the storage census.
        vaults = PACKET.parent / 'RE-010-node115-vaults-code-pair'
        lowercase, = [r for r in json.loads((vaults / 'records.json').read_bytes())['records']
                      if r['id'] == 'node115-thinlto-141cc40']
        self.assertEqual((lowercase['source_offset'], lowercase['end'] - lowercase['start']), (0, 3233))
        digest = hashlib.sha256((vaults / 'placed.bin').read_bytes()[:3233]).hexdigest()
        self.assertEqual(digest, lowercase['source_body_sha256'])
        self.assertNotIn(lowercase['id'], bound)
        bound[lowercase['id']] = digest
        placed = [r for r in rows if r['id'] in bound]
        self.assertEqual(len(placed), 438)
        for row in placed:
            self.assertTrue(row['raw_equal'])
            self.assertEqual(row['source']['body_sha256'], bound[row['id']])
            self.assertNotEqual(row['prior_candidate']['source']['body_sha256'], bound[row['id']])
        # 11 when the packet landed; later relocation fills of these rows (dependency waves) only raise it.
        self.assertGreaterEqual(sum(r['raw_equal'] for r in rows if r['id'] not in bound), 11)
        self.assertTrue(all(r['relocation_qualified'] for r in rows))
        self.assertEqual(
            {r.get('dependency') for r in rows},
            {'vendored-crates', 'rust-std', 'rust-core', 'rust-alloc'},
        )
        self.assertTrue(all(r['component'] == 'foundation' for r in rows))
        other = [(r['start'], r['end']) for r in coverage['windows'] if not r['id'].startswith('node115-thinlto-')]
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
            self.assertNotIn('thinlto_sv', rec['symbol'])
        # Negative controls on own_crate_symbol (legacy and v0 mangling).
        self.assertFalse(self.mod.own_crate_symbol('sysinfo', '_ZN4core5slice4sort17h0123456789abcdefE'))
        self.assertFalse(self.mod.own_crate_symbol('clap', '_ZN5alloc3str7replace17h0123456789abcdefE'))
        self.assertTrue(self.mod.own_crate_symbol('std', '_RNvNtCs123_3std2fs4read'))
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
