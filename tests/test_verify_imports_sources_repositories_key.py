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


class VerifyImportsSourcesKeyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'provenance').mkdir()
        (self.root / 'pinned.txt').write_bytes(b'pinned')
        (self.root / 'provenance' / 'imports.json').write_text(
            json.dumps({'files': [{'path': 'pinned.txt', 'size': 6,
                                   'sha256': hashlib.sha256(b'pinned').hexdigest()}]}))

    def _write_sources(self, document):
        (self.root / 'provenance' / 'sources.json').write_text(
            json.dumps(document))

    def test_sources_missing_repositories_rejected(self):
        self._write_sources({'captured_on': '2026-10-28'})
        with self.assertRaisesRegex(ValueError, 'Invalid sources manifest$'):
            vi.verify(self.root)

    def test_non_dict_sources_rejected(self):
        self._write_sources(['refs/repo'])
        with self.assertRaisesRegex(ValueError, 'Invalid sources manifest$'):
            vi.verify(self.root)

    def test_sources_with_repositories_still_verifies(self):
        self.repo = self.root / 'refs/sub'
        self.repo.mkdir(parents=True)
        (self.repo / 'file').write_text('x')
        for args in (['init', '-q'], ['config', 'user.email', 't@example.invalid'],
                     ['config', 'user.name', 't'], ['add', 'file'],
                     ['commit', '-q', '-m', 'one']):
            subprocess.run(['git', '-C', str(self.repo), *args], check=True)
        commit = subprocess.check_output(
            ['git', '-C', str(self.repo), 'rev-parse', 'HEAD'], text=True).strip()
        self._write_sources({'repositories': [{'path': 'refs/sub', 'commit': commit}]})
        vi.verify(self.root)


if __name__ == '__main__':
    unittest.main()
