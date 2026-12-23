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


def make_git_repo(path):
    path.mkdir(parents=True)
    git = ['git', '-C', str(path)]
    subprocess.run([*git, 'init', '-q'], check=True)
    subprocess.run([*git, 'config', 'user.email', 't@example.invalid'], check=True)
    subprocess.run([*git, 'config', 'user.name', 't'], check=True)
    (path / 'file').write_text('x')
    subprocess.run([*git, 'add', 'file'], check=True)
    subprocess.run([*git, 'commit', '-q', '-m', 'one'], check=True)
    return subprocess.check_output([*git, 'rev-parse', 'HEAD'], text=True).strip()


class VerifyImportsFilesKeyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'provenance').mkdir()
        (self.root / 'provenance' / 'sources.json').write_text(
            json.dumps({'repositories': [
                {'path': 'refs/sub',
                 'commit': make_git_repo(self.root / 'refs/sub')}]}))

    def _write_imports(self, manifest):
        (self.root / 'provenance' / 'imports.json').write_text(
            json.dumps(manifest))

    def test_manifest_missing_files_rejected(self):
        self._write_imports({'source_root': '/tmp'})
        with self.assertRaises(ValueError):
            vi.verify(self.root)

    def test_non_dict_manifest_rejected(self):
        self._write_imports(['bin/node'])
        with self.assertRaises(ValueError):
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
