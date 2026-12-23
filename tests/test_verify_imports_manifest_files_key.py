import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1] / 'tools'


def load_verify_imports():
    spec = importlib.util.spec_from_file_location('artifacts', TOOLS / 'artifacts.py')
    artifacts = importlib.util.module_from_spec(spec)
    sys.modules['artifacts'] = artifacts
    spec.loader.exec_module(artifacts)
    spec = importlib.util.spec_from_file_location('verify_imports', TOOLS / 'verify_imports.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


vi = load_verify_imports()


class VerifyImportsFilesKeyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'provenance').mkdir()
        self.repo = self.root / 'refs/sub'
        self.repo.mkdir(parents=True)
        (self.repo / 'file').write_text('x')
        for args in (['init', '-q'], ['config', 'user.email', 't@example.invalid'],
                     ['config', 'user.name', 't'], ['add', 'file'],
                     ['commit', '-q', '-m', 'one']):
            subprocess.run(['git', '-C', str(self.repo), *args], check=True)
        commit = subprocess.check_output(
            ['git', '-C', str(self.repo), 'rev-parse', 'HEAD'], text=True).strip()
        (self.root / 'provenance' / 'sources.json').write_text(
            json.dumps({'repositories': [{'path': 'refs/sub', 'commit': commit}]}))

    def _write_imports(self, manifest):
        (self.root / 'provenance' / 'imports.json').write_text(
            json.dumps(manifest))

    def test_manifest_missing_files_rejected(self):
        self._write_imports({'source_root': '/tmp'})
        with self.assertRaisesRegex(ValueError, 'Invalid import manifest$'):
            vi.verify(self.root)

    def test_non_dict_manifest_rejected(self):
        self._write_imports(['bin/node'])
        with self.assertRaisesRegex(ValueError, 'Invalid import manifest$'):
            vi.verify(self.root)

    def test_manifest_with_files_still_verifies(self):
        data = b'good'
        (self.root / 'bin').mkdir()
        (self.root / 'bin' / 'node').write_bytes(data)
        self._write_imports({'files': [{'path': 'bin/node', 'size': len(data),
                                        'sha256': hashlib.sha256(data).hexdigest()}]})
        vi.verify(self.root)


if __name__ == '__main__':
    unittest.main()
