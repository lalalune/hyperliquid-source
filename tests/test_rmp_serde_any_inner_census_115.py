"""Verification and negative controls for RE-002-node115-rmp-serde-any-inner-census."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-rmp-serde-any-inner-census'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def _load():
    spec = importlib.util.spec_from_file_location('rmp_serde_any_inner_115', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RmpSerdeAnyInnerCensus115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self.census = json.loads((PACKET / 'census.json').read_text())
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']

    def test_packet_verifies_manifest_and_forbid_unsafe(self):
        self.mod.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-rmp-serde-any-inner-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_rmp/Cargo.toml', 'harness/bin_rmp/src/main.rs', 'harness/lib_rmp/Cargo.toml', 'harness/lib_rmp/src/lib.rs', 'licenses.json'])
        lines = [l for l in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        for rel_src in ('harness/lib_rmp/src/lib.rs', 'harness/bin_rmp/src/main.rs'):
            src = (PACKET / rel_src).read_text()
            self.assertIn('#![forbid(unsafe_code)]', src)
            self.assertNotIn('unsafe ', src)

    def test_only_pinned_placements_match_the_same_census_row(self):
        from census_evidence import own_placements
        db = byte_progress.load_registry(ROOT)
        row = next(w for w in db['windows'] if w['id'].startswith(self.mod.WINDOW_PREFIX)
                   and 'rmp-inner-fields' in w['evidence'])
        db['windows'] = [row]
        prefix = self.mod.WINDOW_PREFIX
        known = own_placements(ROOT, db, prefix)
        link = ROOT / row['evidence']
        archive = ROOT / row['prior_candidate']['path']
        args = (row['id'], row['start'], row['end'])
        sha = row['source']['body_sha256']
        self.assertEqual(known, {(link, *args, sha), (archive, *args, row['target_body_sha256'])})
        self.assertNotIn((archive, *args, sha), known)
        self.assertNotIn((link, *args, '0' * 64), known)
        self.assertNotIn((link, row['id'], row['start'], row['end'] + 1, sha), known)
        self.assertNotIn((link, row['id'] + '-other', row['start'], row['end'], sha), known)
        self.assertFalse(own_placements(ROOT, db, 'another-census-'))
        db['evidence_sha256'][row['evidence']] = '0' * 64
        self.assertNotIn((link, *args, sha), own_placements(ROOT, db, prefix))

    def test_disjoint_from_registry_and_peers(self):
        occupied = self.mod.load_occupied_intervals()
        for w in self.census['windows']:
            self.assertFalse(
                self.mod.overlaps_any(occupied, w['start'], w['end']),
                f"overlap at {hex(w['start'])}",
            )
            self.assertEqual(w['dependency'], 'vendored-crates:rmp-serde')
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
            self.assertTrue(all('dependency' in r for r in rows))
            self.assertTrue(all(r['relocation_qualified'] for r in rows))

    def test_negative_controls_reject_bad_symbols_mutation_jump_table_and_location(self):
        self.assertFalse(self.mod.is_allowed_symbol('_ZN4core3ptr13drop_in_place17h0000000000000000E'))
        self.assertFalse(self.mod.is_allowed_symbol('_ZN27hl_node115_rmp_anyinner_lib12exercise_all17h0000000000000000E'))
        self.assertTrue(self.mod.is_allowed_symbol('_ZN9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner17h0000000000000000E'))

        data = (ROOT / self.mod.TARGET).read_bytes()
        text, rodata, datarelro, rel_map, _, fde_by_start = self.mod.load_node115_elf(data)
        _, _, any_num_vas = self.mod.load_authenticated_pools()
        bodies = (PACKET / 'bodies.bin').read_bytes()

        w = next(x for x in self.census['windows'] if x['elf_proof']['kind'] == 'any_inner')
        src = bodies[w['source_body_offset']:w['source_body_offset'] + w['source_body_len']]
        masked = set()
        for r in w['relocations']:
            masked.update(range(r['offset'], r['offset'] + r['width']))
        i = next(k for k in range(len(src)) if k not in masked)
        mut = bytearray(src)
        mut[i] ^= 0xff
        self.assertFalse(byte_progress.compare(bytes(mut), src, w['relocations'])['relocation_qualified'])

        # Bad jump table target (outside FDE) must be rejected
        self.assertFalse(
            self.mod.verify_jump_table(data, rodata, w['elf_proof']['jump_table_va'], w['start'], w['start'] + 16, 225, 12)
        )
        # Empty rel_map (no Location / GOT proofs) must fail authenticate_any_inner_window
        self.assertIsNone(
            self.mod.authenticate_any_inner_window(
                data, text, rodata, datarelro, {}, fde_by_start, any_num_vas,
                w['start'], w['end'], w['relocations'],
            )
        )


if __name__ == '__main__':
    unittest.main()
