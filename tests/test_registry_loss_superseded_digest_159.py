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

m = load('registry_loss')
def row(digest):
    return {'target': 'node115', 'start': 1, 'end': 9, 'target_body_sha256': digest}
class T(unittest.TestCase):
    def test_same_extent_other_digest_is_a_real_loss(self):
        sup, real = m.superseded(['old'], [{'old': row('a' * 64)}], {'new': row('b' * 64)})
        self.assertEqual((sup, real), ([], ['old']))
    def test_same_extent_same_digest_is_superseded(self):
        sup, real = m.superseded(['old'], [{'old': row('a' * 64)}], {'new': row('a' * 64)})
        self.assertEqual((sup, real), (['old'], []))
if __name__ == '__main__': unittest.main()
