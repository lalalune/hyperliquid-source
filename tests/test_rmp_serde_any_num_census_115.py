"""Tests for RE-002-node115-rmp-serde-any-num-census."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / 'artifacts/node/115/hl-node').is_file():
    for parent in Path(__file__).resolve().parents:
        if (parent / 'artifacts/node/115/hl-node').is_file():
            ROOT = parent
            break

PACKET = ROOT / 'research/work-items/RE-002-node115-rmp-serde-any-num-census'
if not PACKET.is_dir():
    PACKET = ROOT / 'work/scratch/wave11-serde-sret/RE-002-node115-rmp-serde-any-num-census'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def load_census_module():
    spec = importlib.util.spec_from_file_location('rmp_anynum_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestRmpSerdeAnyNumCensus115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census_module()
        cls.doc = json.loads((PACKET / 'census.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.text, cls.rodata, cls.datarelro, _, cls.fde_by_start = cls.mod.load_node115_elf(cls.target)
        cls.visitor_vas, cls.err_custom_vas = cls.mod.load_authenticated_callees()

    def test_exact_storage_requires_matching_bodies_without_fields(self):
        path = PACKET.parent / 'RE-009-i3910-helpers41/comparison.json'
        row, = (r for r in json.loads(path.read_bytes())['records'] if r['start'] == 0x4c225d0)
        self.assertEqual(self.mod.exact_storage_digest(row), row['source_body_sha256'])
        for change in (dict(target_body_sha256='0' * 64), dict(source_body_sha256=None),
                       dict(relocations=[{}]), dict(relocations=None)):
            self.assertIsNone(self.mod.exact_storage_digest({**row, **change}))

    def test_verify_packet_end_to_end(self):
        self.mod.verify(rebuild=False)
        self.assertEqual(self.doc['window_count'], 1117)
        self.assertEqual(self.doc['total_bytes'], 792921)
        self.assertEqual(self.doc['dependency'], 'vendored-crates:rmp-serde')
        self.assertEqual(self.doc['component'], 'foundation')

    def test_relinked_window_skips_only_its_pinned_record(self):
        import hashlib
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        # Use the Wave 20 placement of this exact FDE. Its partially linked
        # body has a different digest from both the input object and node.
        path = 'research/work-items/RE-002-i3929-wave20-serde-peer-relocations/comparison.json'
        report = json.loads((ROOT / path).read_bytes())
        self.assertEqual(report['target_sha256'], self.mod.TARGET_SHA256)
        record, = [r for r in report['records'] if r['id'] == self.mod.WINDOW_PREFIX + '4c1fec0']
        start, end = record['start'], record['end']
        self.assertEqual((start, end), (0x4c1fec0, 0x4c2019e))
        self.assertEqual(self.fde_by_start[start], end)
        offset = self.text['offset'] + start - self.text['address']
        target_digest = hashlib.sha256(self.target[offset:offset + end - start]).hexdigest()
        self.assertEqual(record['target_body_sha256'], target_digest)
        original, = [w for w in self.doc['windows'] if w['id'] == record['id']]
        at = original['source_body_offset']
        self.assertEqual(hashlib.sha256(self.bodies[at:at + end - start]).hexdigest(),
                         record['unlinked_sha256'])
        placed = (ROOT / path).with_name('placed.bin').read_bytes()
        at = record['source_offset']
        self.assertEqual(hashlib.sha256(placed[at:at + end - start]).hexdigest(), record['sha256'])
        row = dict(id=record['id'], start=start, end=end, target='node115',
                   target_body_sha256=target_digest, source={'body_sha256': record['sha256']},
                   evidence=path, prior_candidate={'source': {'body_sha256': record['unlinked_sha256']}})

        # Only the registry and peer report live in the temporary tree.
        # ReaderEvidence still needs the real owner_moves module and moves.tsv.
        owners = ROOT / 'research/work-items/RE-001-node115-four-list-owner-moves'
        with TemporaryDirectory() as tmp, patch.object(self.mod, 'ROOT', Path(tmp)), \
                patch.object(sys, 'path', [str(owners), *sys.path]):
            root = Path(tmp)
            peer = root / path
            peer.parent.mkdir(parents=True)

            def occupied(*, pinned=True, target=self.mod.TARGET_SHA256, **change):
                peer.write_text(json.dumps(dict(target_sha256=target, records=[dict(record, **change)])))
                digest = hashlib.sha256(peer.read_bytes()).hexdigest()
                registry = dict(schema_version=1, windows=[row],
                                evidence_sha256={path: digest if pinned else '0' * 64})
                (root / 'research/byte-windows.json').write_text(json.dumps(registry))
                return self.mod.load_occupied_intervals()

            self.assertFalse(occupied())
            for change in [dict(pinned=False), dict(target='0' * 64), dict(id='other'),
                           dict(start=record['start'] - 1), dict(end=record['end'] + 1),
                           dict(sha256='0' * 64), dict(sha256=target_digest),
                           dict(sha256=record['unlinked_sha256'])]:
                with self.subTest(change=change):
                    self.assertTrue(occupied(**change))

    def test_manifest_and_licenses(self):
        manifest = PACKET / 'MANIFEST.sha256'
        self.assertTrue(manifest.is_file())
        entries = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 9)
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), f'Missing manifest file: {rel}')
            self.assertEqual(self.mod.sha(p.read_bytes()), digest, f'SHA mismatch: {rel}')
        licenses = json.loads((PACKET / 'licenses.json').read_text())
        self.assertEqual(licenses.get('rmp-serde 1.3.0'), 'MIT')

    def test_harness_forbid_unsafe_and_pinned_deps(self):
        for rs in (
            PACKET / 'harness/lib_rmp/src/lib.rs',
            PACKET / 'harness/bin_rmp/src/main.rs',
        ):
            src = rs.read_text()
            self.assertIn('#![forbid(unsafe_code)]', src)
            self.assertNotIn('unsafe ', src)
        cargo = (PACKET / 'harness/lib_rmp/Cargo.toml').read_text()
        self.assertIn('rmp-serde = "=1.3.0"', cargo)
        self.assertIn('serde = { version = "=1.0.229"', cargo)

    def test_placement_upgrades_keep_the_original_intervals(self):
        # Every new source for these two censuses must be bound to its old
        # interval, unlinked object hash, and original target body hash.
        windows = byte_progress.load_registry(ROOT)['windows']
        registry = {w['id']: w for w in windows}
        for packet, prefix, count in (
            ('rmp-number-link', 'node115-rmp-anynum-', 1103),
            ('url-text-link', 'node115-ser-w14-', 2),
        ):
            path = PACKET.parent / ('RE-002-node115-' + packet) / 'linked-comparison.json'
            records = [r for r in json.loads(path.read_bytes())['records'] if r['id'].startswith(prefix)]
            self.assertEqual(len(records), count)
            self.assertEqual(len({r['id'] for r in records}), count)
            for r in records:
                current = registry[r['id']]
                previous = current['prior_candidate']
                self.assertEqual((current['start'], current['end']), (r['start'], r['start'] + r['length']))
                self.assertEqual(previous['source']['body_sha256'], r['unlinked_sha256'])
                self.assertEqual(current['source']['body_sha256'], r['sha256'])
                self.assertEqual(current['target_body_sha256'], r['sha256'])
                self.assertEqual(current['evidence'], str(path.relative_to(ROOT)))

    def test_negative_controls_rejected(self):
        w = self.doc['windows'][0]
        s, e = w['start'], w['end']
        body = self.bodies[w['source_body_offset']:w['source_body_offset'] + w['source_body_len']]
        rels = w['relocations']
        t_va, t_off = self.text['address'], self.text['offset']
        tgt = self.target[t_off + (s - t_va):t_off + (e - t_va)]

        # 1. Single unmasked byte flip must fail byte_progress.compare
        masked = {k for r in rels for k in range(r['offset'], r['offset'] + r['width'])}
        flip_i = next(i for i in range(len(body)) if i not in masked)
        bad_body = bytearray(body)
        bad_body[flip_i] ^= 0xff
        self.assertFalse(byte_progress.compare(bytes(bad_body), tgt, rels)['relocation_qualified'])

        # 2. Truncated FDE extent must fail FDE exact-match check
        self.assertNotEqual(self.fde_by_start.get(s), e - 1)

        # 3. Corrupted jump-table VA must fail verify_jump_table
        self.assertFalse(self.mod.verify_jump_table(self.target, self.rodata, self.rodata['address'], s, e))

        # 4. Unverified PLT32 callee must fail authenticate_any_num_window
        self.assertIsNone(
            self.mod.authenticate_any_num_window(
                self.target, self.text, self.rodata, self.datarelro,
                self.fde_by_start, {}, set(), s, e, rels,
            )
        )


if __name__ == '__main__':
    unittest.main()
