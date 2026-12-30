"""RE-009-i3910-storage-reference-check: recorded references of the storage windows, read back from node #115."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-i3910-storage-reference-check'


class StorageReferenceCheck(unittest.TestCase):
    def test_manifest(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        self.assertEqual({n for _, n in rows}, {p.name for p in PACKET.iterdir() if p.is_file()} - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-reference-check/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'added.json', 'differences.tsv', 'error-display.bin', 'later.json', 'offline.log', 'records.json', 'refs.py', 'verify.py'])
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_reader_error_join_text_is_debug(self):
        record = next(r for r in json.loads((PACKET / 'records.json').read_text()) if r['start'] == '0x16940b0')
        join = next(f for f in record['fields'] if f['offset'] == 0x96)
        self.assertEqual((join['class'], join['to']), ('code', '0x1695cd0'))
        self.assertIn('Debug', join['compiled']['function'])
        source = (ROOT / 'src/node115-db/archive-block/async_reader.rs').read_text()
        self.assertIn('"Tokio spawn_blocking join: {error:?}"', source)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').is_file(), 'node #115 binary required')
    def test_references(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('11 damaged records refused', run.stdout)


if __name__ == '__main__':
    unittest.main()
