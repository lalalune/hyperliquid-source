"""The launcher attests the pinned REA package by name and version."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import rea


class PackageIdentityTests(unittest.TestCase):
    def setUp(self):
        self._root = rea.ROOT
        self._tmp = tempfile.TemporaryDirectory()
        self.package = Path(self._tmp.name) / 'node_modules' / 'rea-agents'
        self.package.mkdir(parents=True)
        rea.ROOT = Path(self._tmp.name)

    def tearDown(self):
        rea.ROOT = self._root
        self._tmp.cleanup()

    def _run(self, raw):
        (self.package / 'package.json').write_text(raw)
        with patch.object(rea, 'find_node',
                          return_value=Path('/tmp/node/bin/node')), \
                patch.object(rea, 'environment', return_value={}), \
                patch.object(rea.os, 'chdir', lambda *args: None), \
                patch.object(rea.os, 'execvpe') as execvpe:
            rea.main([])
            return execvpe

    def test_pinned_package_still_launches(self):
        execvpe = self._run(json.dumps(
            {'name': 'rea-agents', 'version': rea.CONFIG['version']}))
        execvpe.assert_called_once()

    def test_wrong_package_name_refused(self):
        # A different package carrying the pinned version must not
        # launch its scripts/rea.mjs as the pinned REA.
        with self.assertRaisesRegex(ValueError, 'package name differs'):
            self._run(json.dumps(
                {'name': 'not-rea', 'version': rea.CONFIG['version']}))

    def test_non_object_package_json_refused_cleanly(self):
        with self.assertRaisesRegex(ValueError, 'expected an object'):
            self._run('["rea-agents"]')

    def test_duplicate_version_key_refused(self):
        raw = ('{"name": "rea-agents", "version": "0.0.0", '
               '"version": "%s"}' % rea.CONFIG['version'])
        with self.assertRaisesRegex(ValueError, 'Invalid REA package.json'):
            self._run(raw)


if __name__ == '__main__':
    unittest.main()
