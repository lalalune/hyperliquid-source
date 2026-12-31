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

m=load('footer_magic_115')
class T(unittest.TestCase):
    def test_rebound_substitutions_are_refused(self):
        saved=m.SUBSTITUTIONS; m.SUBSTITUTIONS={m.BLOCK_CURRENT:0}
        try:
            with self.assertRaises(ValueError):
                m.build_footer(0,0,m.BLOCK_CURRENT,(0,0),(0,0))
        finally: m.SUBSTITUTIONS=saved
    def test_legacy_footer_still_substitutes(self):
        out=m.build_footer(0,0,m.BLOCK_CURRENT,(0,0),(0,0))
        self.assertEqual(int.from_bytes(out[40:48],"little"),m.BLOCK_LEGACY)

if __name__=='__main__': unittest.main()
