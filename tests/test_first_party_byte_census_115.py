"""Independent verification and negative controls for first-party node #115 byte census."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

_SPEC = importlib.util.spec_from_file_location(
    'fp_byte_census_115',
    ROOT / 'research/work-items/RE-001-node115-first-party-byte-census/census.py',
)
fp_census = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(fp_census)


class FirstPartyByteCensus115Tests(unittest.TestCase):
    def test_panic_cleanup_tls_pair_in_supervised_thread(self):
        self.check_panic_cleanup('supervision', 0x15b8e40, [(349, 0), (357, 8)])
        self.check_panic_cleanup('blocking-handoff', 0x2b1f600,
                                 [(917, 0), (928, 8), (1131, 0), (1139, 8)])
        self.check_panic_cleanup('blocking-handoff', 0x2b18580, [(518, 0), (529, 8)])

    def check_panic_cleanup(self, packet_name, address, expected):
        packet = ROOT / f'research/work-items/RE-001-node115-foundation-{packet_name}'
        records = json.loads((packet / 'records.json').read_text())['records']
        row, = [r for r in records if r['start'] == address]
        start = row['source_offset']
        target = bytes.fromhex(row['target_hex'])
        source = bytes.fromhex((packet / 'rebuilt.hex').read_text())[start:start+len(target)]
        fields = [r for r in row['relocations'] if r['kind'] == 23]
        self.assertEqual([(f['offset'], f['addend']) for f in fields], expected)
        self.assertEqual(byte_progress.compare(source, target, fields)['relocation_bytes'], 4*len(fields))
        for dec, clear in zip(fields[::2], fields[1::2], strict=True):
            for field in (dec, clear):
                self.assertEqual(field['tls_offset'], -0x460)
                for change in (dict(addend=4), dict(tls_offset=-0x458), dict(offset=field['offset']+1)):
                    with self.assertRaisesRegex(ValueError, 'TPOFF32'):
                        byte_progress.compare(source, target, [dict(field, **change)])
                for i in range(dec['offset']-5, clear['offset']+5):
                    for buf in (source, target):
                        damaged = bytearray(buf)
                        damaged[i] ^= 1
                        with self.assertRaisesRegex(ValueError, 'TPOFF32'):
                            if buf is source:
                                byte_progress.compare(damaged, target, [field])
                            else:
                                byte_progress.compare(source, damaged, [field])

    def test_local_exec_tls_displacements_in_generated_name(self):
        packet = ROOT / 'research/work-items/RE-001-node115-foundation-registration-retry'
        records = json.loads((packet / 'records.json').read_text())['records']
        row, = [r for r in records if r['start'] == 0x1501360]
        start = row['source_offset']
        source = bytes.fromhex((packet / 'rebuilt.hex').read_text())[start:start+912]
        target = bytes.fromhex(row['target_hex'])
        fields = [f for f in row['relocations'] if f['kind'] == 23]
        self.assertEqual([(f['offset'], f['addend']) for f in fields], [(18, 8), (41, 0), (810, 0)])
        for f in fields:
            p = f['offset']
            self.assertEqual(f['tls_offset'], -0x4a8)
            self.assertEqual(byte_progress.compare(source, target, [f])['relocation_bytes'], 4)
            for change in (dict(tls_offset=None), dict(tls_offset=-1), dict(addend=4),
                           dict(relaxation='gottpoff-ie-le')):
                with self.assertRaises(ValueError):
                    byte_progress.compare(source, target, [dict(f, **change)])
            for offset in (p-1, p):
                damaged = bytearray(target)
                damaged[offset] ^= 1
                with self.assertRaisesRegex(ValueError, 'TPOFF32'):
                    byte_progress.compare(source, damaged, [f])
        with self.assertRaisesRegex(ValueError, 'TPOFF32'):
            byte_progress.compare(source[:22], target[:22], fields[:1])

    def test_committed_packet_verifies_against_authenticated_node115(self):
        result = fp_census.verify_committed(ROOT, rebuild=False)
        totals = result['totals']
        self.assertEqual(totals['windows'], 1008)
        self.assertEqual(totals['relocation_qualified_windows'], 1008)
        self.assertEqual(totals['components'], 23)
        self.assertEqual(totals['bytes'], 138449)
        self.assertEqual(totals['raw_equal_windows'], 6)

    def test_registry_registers_first_party_windows_separately_from_dependencies(self):
        components = json.loads((ROOT / 'research/components.json').read_text())['components']
        coverage = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', components)
        fp_rows = [r for r in coverage['windows'] if 'dependency' not in r]
        dep_rows = [r for r in coverage['windows'] if 'dependency' in r]
        self.assertEqual(len(fp_rows), 5412)
        self.assertTrue(all(r['id'].startswith(('node115-fp-', 'node115-w20-fp-')) for r in fp_rows))
        self.assertTrue(all(r['relocation_qualified'] for r in fp_rows))
        self.assertEqual(len(dep_rows), 63922)
        self.assertEqual(sum(c['windows'] for c in coverage['components'].values()), 5412)
        self.assertEqual(
            sum(c['bytes'] for c in coverage['components'].values()),
            sum(r['bytes'] for r in fp_rows),
        )

    def test_negative_controls_reject_non_relocation_byte_mutation(self):
        census_data = json.loads(
            (ROOT / 'research/work-items/RE-001-node115-first-party-byte-census/census.json').read_text()
        )
        bodies = (ROOT / 'research/work-items/RE-001-node115-first-party-byte-census/bodies.bin').read_bytes()
        # Pick one zero-relocation raw-equal window and one relocation-qualified window
        raw_rec = next(r for r in census_data['records'] if r['raw_equal'] and not r['relocations'])
        rel_rec = next(r for r in census_data['records'] if r['relocations'])
        for rec in (raw_rec, rel_rec):
            src = bytearray(bodies[rec['source_offset']:rec['source_offset'] + rec['bytes']])
            masked = set()
            for row in rec['relocations']:
                masked.update(range(row['offset'], row['offset'] + row['width']))
            unmasked_idx = next(i for i in range(len(src)) if i not in masked)
            mutated = bytes(src[:unmasked_idx]) + bytes([src[unmasked_idx] ^ 0xff]) + bytes(src[unmasked_idx + 1:])
            cmp = byte_progress.compare(mutated, bytes(src), rec['relocations'])
            self.assertFalse(cmp['relocation_qualified'])
            self.assertIn(unmasked_idx, cmp['non_relocation_difference_offsets'])


if __name__ == '__main__':
    unittest.main()
