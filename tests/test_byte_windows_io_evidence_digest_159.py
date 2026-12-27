import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)
import unittest

import json, tempfile
m = load('byte_windows_io')
class T(unittest.TestCase):
    def _root(self, tmp):
        root = Path(tmp); (root / 'research').mkdir()
        (root / 'research/byte-windows.json').write_text(json.dumps({'schema_version': 1, 'windows': [{'id': 'w1'}]}))
        return root
    def test_non_digest_evidence_value_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                m.replace_windows(self._root(tmp), {'w1': {'id': 'w1'}}, evidence_sha256={'research/x.json': 'not-a-digest'})
    def test_hex_digest_evidence_value_still_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp)
            m.replace_windows(root, {'w1': {'id': 'w1'}}, evidence_sha256={'research/x.json': 'a' * 64})
            self.assertEqual(json.loads((root / 'research/byte-windows.json').read_text())['evidence_sha256'], {'research/x.json': 'a' * 64})
if __name__ == '__main__': unittest.main()
