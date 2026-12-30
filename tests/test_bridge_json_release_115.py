"""Bridge functions of node #115 compiled with serde_json 1.0.152, and complete unwind records of bridge functions (issue #3917)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import byte_progress  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402

REL = 'research/work-items/RE-011-i3917-bridge-json-release'
PACKET = ROOT / REL


class BridgeJsonRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / 'comparison.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3917-bridge-json-release/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'comparison.json', 'compiled.json', 'cross/cargo', 'cross/env.sh', 'cross/fakear', 'cross/fakecc', 'cross/fakeld', 'cross/linux.toml', 'cross/rustc', 'last.sh', 'match.py', 'offline.log', 'placed.bin', 'release.py', 'release.tsv', 'run.sh', 'stage.py', 'steps-unwind.tsv', 'steps.tsv', 'unwind.jsonl', 'unwind.tsv', 'windows.txt'])
        listed = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in listed:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertEqual({name for _, name in listed},
                         {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts} - {'MANIFEST.sha256'})

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').is_file(), 'needs node #115')
    def test_compiled_bodies_and_records_against_the_node(self):
        done = subprocess.run([sys.executable, '-B', str(PACKET / 'release.py'), '--check'], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout[-2000:] + done.stderr[-2000:])
        self.assertIn('check passed', done.stdout)

    def test_every_body_has_an_equal_location_of_the_release(self):
        """The Location shows the release: the same line and column of serde_json as in #115, from the compiled object."""
        for r in self.doc['records']:
            self.assertTrue(r['serde_json_locations'], hex(r['start']))
            self.assertNotIn('DIFFERS', r['result'], hex(r['start']))

    def test_registry(self):
        registry = byte_progress.load_registry(ROOT)
        chain, rows = ReplacedRows(ROOT, registry), {w['start']: w for w in registry['windows'] if w['target'] == 'node115'}
        for r in self.doc['records']:
            row = chain.pinned(rows[r['start']], lambda w: w['source']['path'] == REL + '/placed.bin')
            self.assertEqual((row['end'], row['source']['body_sha256']), (r['end'], r['body_sha256']))
            self.assertEqual(row['source']['body_sha256'], row['target_body_sha256'])
            self.assertIn('prior_candidate', row)


if __name__ == '__main__':
    unittest.main()
