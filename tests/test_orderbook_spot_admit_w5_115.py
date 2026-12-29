"""Regression tests for RE-006 #3915 orderbook spot order admission twins (0x2894fa0, 0x517af50, 0x517c040) on node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-006-node115-orderbook-spot-admit-w5'
SHARD = ROOT / 'research/byte-windows/node115-orderbook-spot-admit-w5.json'
INDEX = ROOT / 'research/byte-windows.json'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402
import unwind_compare_115 as unwind_cmp  # noqa: E402
import unwind_registry  # noqa: E402


class TestOrderbookSpotAdmitW5Node115(unittest.TestCase):
    def test_shard_registration_and_pins(self):
        idx = json.loads(INDEX.read_text(encoding='utf-8'))
        shard_rel = 'research/byte-windows/node115-orderbook-spot-admit-w5.json'
        self.assertIn(shard_rel, idx['shards'])
        for rel in (
            shard_rel,
            'research/work-items/RE-006-node115-orderbook-spot-admit-w5/bodies.bin',
            'research/work-items/RE-006-node115-orderbook-spot-admit-w5/census.json',
        ):
            expected = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()
            self.assertEqual(idx['evidence_sha256'].get(rel), expected, rel)

        shard = json.loads(SHARD.read_text(encoding='utf-8'))
        self.assertEqual(shard['schema_version'], 1)
        self.assertEqual(len(shard['windows']), 3)
        ids = [w['id'] for w in shard['windows']]
        self.assertEqual(ids, [
            'node115-i3915-orderbook-spot-admit-noop-a-2894fa0',
            'node115-i3915-orderbook-spot-admit-noop-b-517af50',
            'node115-i3915-orderbook-spot-admit-live-517c040',
        ])
        for w in shard['windows']:
            self.assertEqual(w['component'], 'orderbook')
            self.assertEqual(w['target'], 'node115')

    def test_zero_non_relocation_diffs_and_exact_unwind(self):
        census = json.loads((PKT / 'census.json').read_text(encoding='utf-8'))
        bodies = (PKT / 'bodies.bin').read_bytes()
        target = unwind_cmp.load_target()
        self.assertEqual(len(census['records']), 3)
        total_bytes = 0
        total_non_reloc = 0
        for rec in census['records']:
            va, end = rec['start'], rec['end']
            length = end - va
            total_bytes += length
            raw = target.body(va, length)
            cand = bodies[rec['source_offset']:rec['source_offset'] + length]
            rel_fields = [
                dict(offset=r['offset'], width=r['width'], kind=r['kind'], addend=r['addend'])
                for r in rec['relocations']
            ]
            stats = bp.compare(cand, raw, rel_fields)
            self.assertTrue(stats['relocation_qualified'], rec['role'])
            self.assertEqual(stats['non_relocation_difference_offsets'], [], rec['role'])
            total_non_reloc += stats['equal_non_relocation_bytes']
            tf = target.frame(va)
            self.assertEqual(bytes.fromhex(rec['cfa_hex']), tf['cfa'], rec['role'])
            self.assertEqual(bytes.fromhex(rec['cie_hex']), tf['cie'], rec['role'])
            self.assertIsNone(tf['lsda'], rec['role'])
            self.assertEqual(rec['lsda_bytes'], 0, rec['role'])
            self.assertEqual(rec['lsda_hex'], '', rec['role'])
        shard = json.loads(SHARD.read_text(encoding='utf-8'))
        for w in shard['windows']:
            self.assertTrue(unwind_registry.validate_unwind_record(w['unwind'], w['start'], target), w['id'])
        self.assertEqual(total_bytes, 6183)
        self.assertEqual(total_non_reloc, 5931)

    def test_verify_script_and_negative_controls(self):
        r = subprocess.run(
            [sys.executable, '-B', str(PKT / 'verify.py'), '--self-test'],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('self-test negative controls passed', r.stdout)
        self.assertIn('OK', r.stdout)


if __name__ == '__main__':
    unittest.main()
