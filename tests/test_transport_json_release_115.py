"""The two JSON readers of the IP limiter configuration of node #115 compiled with serde_json 1.0.152 (issue #3911)."""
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

REL = 'research/work-items/RE-012-i3911-transport-json-release'
PACKET = ROOT / REL
HAVE_NODE = (ROOT / 'artifacts/node/115/hl-node').is_file()


class TransportJsonRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = {r['start']: r for r in json.loads((PACKET / 'comparison.json').read_text())['records']}

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3911-transport-json-release/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'comparison.json', 'compiled.json', 'cross/cargo', 'cross/fakear', 'cross/fakecc', 'cross/fakeld', 'cross/linux.toml', 'cross/rustc', 'harness/Cargo.lock', 'harness/Cargo.toml.in', 'offline.log', 'placed.bin', 'release.py'])
        listed = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in listed:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertEqual({name for _, name in listed},
                         {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts} - {'MANIFEST.sha256'})

    def test_the_library_is_the_published_release(self):
        lock = (PACKET / 'harness/Cargo.lock').read_text()
        self.assertIn('name = "serde_json"\nversion = "1.0.152"\n', lock)
        self.assertIn('/src/global-constants/vendor/serde_json-1.0.152"', (PACKET / 'harness/Cargo.toml.in').read_text())
        toml = (ROOT / 'src/global-constants/vendor/serde_json-1.0.152/Cargo.toml').read_text()
        self.assertIn('\nversion = "1.0.152"\n', toml)

    @unittest.skipUnless(HAVE_NODE, 'needs node #115')
    def test_compiled_bodies_against_the_node(self):
        done = subprocess.run([sys.executable, '-B', str(PACKET / 'release.py'), '--check'], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout[-2000:] + done.stderr[-2000:])
        self.assertTrue(done.stdout.endswith('check passed\n'))

    @unittest.skipUnless(HAVE_NODE, 'needs node #115')
    def test_corrupted_input_is_refused(self):
        done = subprocess.run([sys.executable, '-B', str(PACKET / 'release.py'), '--self-test'], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout[-2000:] + done.stderr[-2000:])
        self.assertTrue(done.stdout.endswith('self-test passed\n'))

    def test_every_data_operand_has_the_content_of_the_node(self):
        for start, data in (('0x526d450', 14), ('0x477ad40', 21)):
            r = self.records[start]
            self.assertEqual((r['data_operands'], r['fields_by_class']['equal']), (data, data), start)
            self.assertNotIn('differs', r['fields_by_class'])
            self.assertTrue(any(x.endswith('/serde_json/src/read.rs:570:9') for x in r['locations']), start)

    def test_registry(self):
        registry, r = byte_progress.load_registry(ROOT), self.records['0x526d450']
        row, = (w for w in registry['windows'] if w['target'] == 'node115' and w['start'] == 0x526d450)
        row = ReplacedRows(ROOT, registry).pinned(row, lambda w: w['source']['path'] == REL + '/placed.bin')
        self.assertEqual((row['end'], row['source']['body_sha256']), (int(r['end'], 16), r['body_sha256']))
        self.assertEqual(row['source']['body_sha256'], row['target_body_sha256'])
        self.assertEqual(row['prior_candidate']['evidence'], 'research/work-items/RE-012-i3911-transport-relocations-final/comparison.json')


if __name__ == '__main__':
    unittest.main()
