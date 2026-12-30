"""Offline checks of RE-006-node115-transport-4of4-dec24-rate-buckets-call-once."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-rate-buckets-call-once'


class RateBucketsCallOnce(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-transport-4of4-dec24-rate-buckets-call-once/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'location.json', 'offline.log', 'records.json', 'results.tsv', 'spellings.tsv', 'verify.py'])

    def test_lock_file_of_the_source_packet_names_no_registry(self):
        lock = PACKET.parent / 'RE-012-i3911-rate-buckets-new-4784130/harness/Cargo.lock'
        self.assertNotIn('registry+', lock.read_text())

    def test_chosen_spelling_is_the_first_with_code_and_location(self):
        rows = [line.split('\t') for line in (PACKET / 'spellings.tsv').read_text().splitlines()[1:]]
        fits = [r[0] for r in rows if r[1:] == ['1559', 'equal', 'core/src/ops/function.rs:250:5']]
        self.assertEqual(fits, ['chosen', 'with_spec(open_tracker), #[inline(always)]'])

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        self.assertEqual(len(json.loads((PACKET / 'records.json').read_text())), 1)
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 13)


if __name__ == '__main__':
    unittest.main()
