"""Verification and negative controls for RE-002-node115-rmp-serde-json-monomorph-census."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / 'tools/byte_progress.py').is_file():
    # Support running from work/scratch/wave13-rmp-serde-json/tests/
    for p in Path(__file__).resolve().parents:
        if (p / 'tools/byte_progress.py').is_file():
            ROOT = p
            break

PACKET = ROOT / 'research/work-items/RE-002-node115-rmp-serde-json-monomorph-census'
if not PACKET.is_dir():
    PACKET = Path(__file__).resolve().parents[1] / 'RE-002-node115-rmp-serde-json-monomorph-census'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def _load():
    spec = importlib.util.spec_from_file_location('rmp_serde_json_mono_115', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RmpSerdeJsonMonomorphCensus115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self.census = json.loads((PACKET / 'census.json').read_text())
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']

    def test_packet_verifies_manifest_and_forbid_unsafe(self):
        self.mod.verify()
        lines = [l for l in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        for rel_src in ('harness/lib_rj/src/lib.rs', 'harness/bin_rj/src/main.rs'):
            src = (PACKET / rel_src).read_text()
            self.assertIn('#![forbid(unsafe_code)]', src)
            self.assertNotIn('unsafe ', src)

    def test_shared_publication_requires_both_digests_and_bounds(self):
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        with TemporaryDirectory() as tmp, patch.object(self.mod, 'ROOT', Path(tmp)):
            root = Path(tmp)
            path = 'research/work-items/RE-012-node115-visor-state-publication/records.json'
            peer = root / path
            peer.parent.mkdir(parents=True)
            record = dict(start=0x520a2f0, end=0x520a43a, source_body_sha256='1' * 64,
                          target_body_sha256='2' * 64)
            row = dict(record, id=self.mod.WINDOW_PREFIX + '520a2f0',
                       source={'body_sha256': record['source_body_sha256']})

            def scan(extra, *, pinned=True):
                peer.write_text(json.dumps({'records': [{**record, **extra}]}))
                sha = hashlib.sha256(peer.read_bytes()).hexdigest()
                db = {'schema_version': 1, 'windows': [row], 'evidence_sha256': {path: sha if pinned else '0' * 64}}
                (root / 'research/byte-windows.json').write_text(json.dumps(db))
                return self.mod.load_occupied_intervals()

            self.assertEqual(scan({}), [])
            self.assertTrue(scan({}, pinned=False))
            for change in [{'start': record['start'] - 1}, {'end': record['end'] + 1},
                           {'source_body_sha256': '3' * 64}, {'target_body_sha256': '4' * 64},
                           {'id': 'another-window'}]:
                with self.subTest(change=change):
                    self.assertTrue(scan(change))

    def test_peer_row_repeats_own_window_only_with_the_same_body(self):
        repeats = self.mod.repeats_own_window
        mine = self.census['windows'][0]
        registered = dict(mine, target_body_sha256='2' * 64)
        body = mine['source_body_sha256']
        placed = dict(id=mine['id'], start=mine['start'], end=mine['end'],
                      unlinked_sha256=body, target_body_sha256='2' * 64)
        rebuilt = dict(start=mine['start'], end=mine['end'], source_body_sha256=body)
        self.assertTrue(repeats(placed, mine, registered))
        self.assertTrue(repeats(rebuilt, mine, registered))
        for row in (dict(placed, unlinked_sha256='3' * 64), dict(placed, id='another-window'),
                    dict(placed, target_body_sha256='4' * 64), dict(rebuilt, source_body_sha256='3' * 64),
                    dict(rebuilt, target_body_sha256='4' * 64), dict(rebuilt, id=mine['id'])):
            with self.subTest(row=row):
                self.assertFalse(repeats(row, mine, registered))
        self.assertFalse(repeats(placed, None, registered))
        self.assertFalse(repeats(placed, mine, None))
        self.assertFalse(repeats(placed, mine, dict(registered, id='another-window')))

    def test_shared_comparisons_require_the_original_evidence(self):
        readers = self.mod.ReaderEvidence(ROOT, PACKET, byte_progress.load_registry(ROOT),
                                          self.mod.WINDOW_PREFIX)
        readers.originals()
        repeats = self.mod.repeated_comparison
        for name, collection, start in (
                ('RE-004-i3913-fees-tagged-relocations-final/previous.json', 'windows', 0x267bab0),
                ('RE-005-i3912-trailing-helpers/comparison.json', 'records', 0x4719120)):
            path = PACKET.parent / name
            raw = path.read_bytes()
            row, = (r for r in json.loads(raw)[collection] if r['start'] == start)
            key = start, row['end']
            self.assertTrue(repeats(path, raw, row, readers, key))
            self.assertFalse(repeats(path, raw + b' ', row, readers, key))
            self.assertFalse(repeats(path.with_suffix('.other'), raw, row, readers, key))
            changed = dict(id='wrong') if collection == 'windows' else dict(offset=row['offset'] + 1)
            for edit in (changed, dict(end=row['end'] - 1), dict(target_body_sha256='0' * 64)):
                self.assertFalse(repeats(path, raw, {**row, **edit}, readers, key))

        for start in (0x17fbb40, 0x21df140, 0x2cf1300):
            key, = (k for k in readers.active if k[0] == start)
            own, _, _ = readers.owner(key)
            report, = (r for r in readers.direct.values() if own['id'] in r)
            placed = report[own['id']]
            for edit in (dict(id='wrong'), dict(relocations=[{}]), dict(length=0),
                         dict(source_offset=-1), dict(source_body_sha256='0' * 64)):
                report[own['id']] = {**placed, **edit}
                self.assertIsNone(readers.owner(key))
            report[own['id']] = placed

    def test_disjoint_from_registry_and_peers(self):
        occupied = self.mod.load_occupied_intervals()
        for w in self.census['windows']:
            self.assertFalse(
                self.mod.overlaps_any(occupied, w['start'], w['end']),
                f"overlap at {hex(w['start'])}",
            )
            self.assertIn(w['dependency'], self.mod.DEP_META)
            self.assertEqual(w['component'], 'foundation')
            self.assertTrue(w['relocation_qualified'])
        bw = byte_progress.load_registry(ROOT)
        reg_rows = [w for w in bw['windows'] if w['id'].startswith(self.mod.WINDOW_PREFIX)]
        if reg_rows:
            cov = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', self.components)
            rows = [r for r in cov['windows'] if r['id'].startswith(self.mod.WINDOW_PREFIX)]
            self.assertEqual(
                (len(rows), sum(r['bytes'] for r in rows)),
                (self.census['window_count'], self.census['total_bytes']),
            )
            # Three ids now belong to fees. Check the original attribution
            # only after reversing exact, documented owner transitions.
            from owner_moves import before
            original = before(reg_rows)
            self.assertTrue(all(r['component'] == 'foundation' and
                                r.get('dependency') == 'vendored-crates' for r in original))
            self.assertTrue(all(r['relocation_qualified'] for r in rows))

    def test_negative_controls_reject_bad_symbols_mutation_and_first_party_leak(self):
        self.assertIsNone(self.mod.classify_symbol('_ZN4core3ptr13drop_in_place17h0000000000000000E'))
        self.assertIsNone(self.mod.classify_symbol('_ZN23hl_node115_rmp_json_lib12exercise_all17h0000000000000000E'))
        self.assertEqual(
            self.mod.classify_symbol('_ZN10serde_json2de21Deserializer$LT$R$GT$12parse_number17h0000000000000000E'),
            'vendored-crates:serde_json',
        )
        self.assertTrue(self.mod.is_first_party_location('/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs'))
        self.assertFalse(self.mod.is_first_party_location('/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/de.rs'))

        bodies = (PACKET / 'bodies.bin').read_bytes()
        w = self.census['windows'][0]
        src = bodies[w['source_body_offset']:w['source_body_offset'] + w['source_body_len']]
        masked = set()
        for r in w['relocations']:
            masked.update(range(r['offset'], r['offset'] + r['width']))
        i = next(k for k in range(len(src)) if k not in masked)
        mut = bytearray(src)
        mut[i] ^= 0xff
        self.assertFalse(byte_progress.compare(bytes(mut), src, w['relocations'])['relocation_qualified'])


if __name__ == '__main__':
    unittest.main()
