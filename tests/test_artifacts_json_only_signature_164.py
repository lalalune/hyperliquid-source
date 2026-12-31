import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    override = os.environ.get('MODULE_PATH')
    if override:
        sys.path.insert(0, str(Path(override).parent))
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    sys.path.insert(0, str(root/'tools'))
    return importlib.import_module(name)
import unittest

m=load('artifacts')
def manifest(paths): return {'files':[{'path':p} for p in paths]}
class T(unittest.TestCase):
    def test_json_only_coverage_is_refused(self):
        with self.assertRaises(ValueError):
            m.signature_pairs(manifest(['a.json','a.json.asc',m.KEY]))
    def test_signed_binary_still_pairs(self):
        self.assertEqual(
            m.signature_pairs(manifest(['node','node.asc',m.KEY])),
            [('node','node.asc')])

if __name__=='__main__': unittest.main()
