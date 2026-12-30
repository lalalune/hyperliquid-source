"""Offline checks of RE-006-node115-transport-4of4-dec24-rate-exempt-closure."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
WI = ROOT / 'research/work-items'
PACKET = WI / 'RE-006-node115-transport-4of4-dec24-rate-exempt-closure'
SHARDS = ROOT / 'research/byte-windows'


def window(shard, start):
    found, = [w for w in json.loads((SHARDS / shard).read_text())['windows'] if w['start'] == start]
    return found


class RateExemptClosure(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-transport-4of4-dec24-rate-exempt-closure/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'placed.bin', 'records.json', 'results.tsv', 'verify.py'])

    def test_lock_file_of_the_source_packet_names_no_registry(self):
        self.assertNotIn('registry+', (WI / 'RE-012-i3911-rate-buckets-new-4784130/harness/Cargo.lock').read_text())

    def test_window_is_the_placed_body(self):
        w = window('serialization-mod-dec24-transport-closures.json', 0x4783530)
        body = (PACKET / 'placed.bin').read_bytes()
        self.assertEqual((w['component'], w['end'] - w['start'], w['source']['length']), ('transport', 3, 3))
        self.assertEqual({hashlib.sha256(body).hexdigest()}, {w['target_body_sha256'], w['source']['body_sha256']})
        self.assertNotIn('dependency', w)

    def test_storage_row_uses_the_blind_placement(self):
        w = window('exact-copies-differing-callees.json', 0x2ddea30)
        wanted = json.loads((WI / 'RE-009-i3910-storage-dec24-route-release/proposed-window.json').read_text())['window']
        # Its owner may cite a newer build; extent and body stay those of the blind placement.
        same = ('start', 'end', 'target_body_sha256')
        self.assertEqual([w[k] for k in same], [wanted[k] for k in same])
        source = w['source']
        body = (ROOT / source['path']).read_bytes()[source['offset']:source['offset'] + source['length']]
        self.assertEqual({hashlib.sha256(body).hexdigest()}, {source['body_sha256'], wanted['source']['body_sha256']})
        self.assertEqual(w['id'], 'node115-dcopy-2ddea30')

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_record_equals_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 12)


if __name__ == '__main__':
    unittest.main()
