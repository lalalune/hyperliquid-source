"""Verification and negative controls for RE-002-node115-rmp-serde-opaque-containers-census."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / 'tools/byte_progress.py').is_file():
    for p in Path(__file__).resolve().parents:
        if (p / 'tools/byte_progress.py').is_file():
            ROOT = p
            break

PACKET = ROOT / 'research/work-items/RE-002-node115-rmp-serde-opaque-containers-census'
if not PACKET.is_dir():
    PACKET = Path(__file__).resolve().parents[1] / 'RE-002-node115-rmp-serde-opaque-containers-census'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
from packet_files import as_registered  # noqa: E402


def _load():
    spec = importlib.util.spec_from_file_location('rmp_opaq_w16_115', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RmpSerdeOpaqueContainersCensus115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self.census = json.loads((PACKET / 'census.json').read_text())
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']

    def test_packet_verifies_manifest_and_forbid_unsafe(self):
        self.mod.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-rmp-serde-opaque-containers-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_opaq/Cargo.toml', 'harness/bin_opaq/src/main.rs', 'harness/lib_opaq/Cargo.toml', 'harness/lib_opaq/src/lib.rs', 'licenses.json'])
        lines = [l for l in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        for rel_src in ('harness/lib_opaq/src/lib.rs', 'harness/bin_opaq/src/main.rs'):
            src = (PACKET / rel_src).read_text()
            self.assertIn('#![forbid(unsafe_code)]', src)
            self.assertNotIn('unsafe ', src)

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
        reg_rows = [w for w in as_registered(bw['windows'], PACKET.name) if w['id'].startswith(self.mod.WINDOW_PREFIX)]
        if reg_rows:
            cov = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', self.components)
            rows = [r for r in cov['windows'] if r['id'].startswith(self.mod.WINDOW_PREFIX)]
            self.assertEqual(
                (len(rows), sum(r['bytes'] for r in rows)),
                (self.census['window_count'], self.census['total_bytes']),
            )
            self.assertTrue(all('dependency' in r for r in rows))
            self.assertTrue(all(r['relocation_qualified'] for r in rows))

    def test_negative_controls_reject_bad_symbols_mutation_and_first_party_leak(self):
        self.assertIsNone(self.mod.classify_symbol('_ZN4core3ptr13drop_in_place17h0000000000000000E'))
        self.assertIsNone(self.mod.classify_symbol('_ZN23hl_node115_rmp_opaq_lib12exercise_all17h0000000000000000E'))
        self.assertEqual(
            self.mod.classify_symbol('_ZN9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner17h0000000000000000E'),
            'vendored-crates:rmp-serde',
        )
        self.assertTrue(self.mod.is_first_party_location('/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs'))
        self.assertFalse(self.mod.is_first_party_location('/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/decode.rs'))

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
