import unittest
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
a = load('artifacts')
class T(unittest.TestCase):
    def manifest(self, paths):
        return {'files': [{'path': p} for p in paths]}
    def test_pub_key_sibling_signature_is_verified(self):
        # pub_key.asc is the verification KEY, but when its sibling
        # pub_key is itself a manifest artifact, that .asc is also
        # pub_key's detached signature and must be in the pairs.
        pairs = a.signature_pairs(self.manifest(
            ['bin', 'bin.asc', 'artifacts/keys/pub_key', a.KEY]))
        self.assertIn(('artifacts/keys/pub_key', a.KEY), pairs)
    def test_key_without_sibling_stays_excluded(self):
        pairs = a.signature_pairs(self.manifest(['bin', 'bin.asc', a.KEY]))
        self.assertEqual(pairs, [('bin', 'bin.asc')])
if __name__ == '__main__': unittest.main()
