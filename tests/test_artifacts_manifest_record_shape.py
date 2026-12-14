"""Artifact manifest records must carry an exact size and SHA-256 identity.

A boolean or float size compares equal to a small integer size, and a
non-integer size reaches the recovery size arithmetic in fetch_one, where
the resulting TypeError escapes fetch_all instead of being collected as
one item's failure. The manifest is the authority for the pinned #115
inputs, so its record shape is validated at load.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('artifacts', Path(__file__).resolve().parents[1] / 'tools/artifacts.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)


class ArtifactsManifestRecordShapeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'provenance').mkdir()
        self.data = b'x'
        (self.root / 'node').write_bytes(self.data)
        self.good = {'path': 'node', 'size': len(self.data),
                     'sha256': hashlib.sha256(self.data).hexdigest()}

    def load(self, item):
        (self.root / 'provenance/artifacts.json').write_text(json.dumps({'files': [item]}))
        return a.load_manifest(self.root)

    def test_exact_record_loads_and_checks(self):
        manifest = self.load(self.good)
        a.check(self.root / 'node', manifest['files'][0])

    def test_non_exact_size_or_digest_is_rejected_at_load(self):
        for bad in ({**self.good, 'size': True}, {**self.good, 'size': 1.0},
                    {**self.good, 'size': '1'}, {**self.good, 'size': -1},
                    {**self.good, 'sha256': 123}, {**self.good, 'sha256': 'zz' * 32},
                    {**self.good, 'recovery_url': 7}):
            with self.assertRaisesRegex(ValueError, 'Invalid artifact record'):
                self.load(bad)


if __name__ == '__main__':
    unittest.main()
