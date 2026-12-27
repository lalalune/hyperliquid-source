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
m=load('catalogue')
class T(unittest.TestCase):
    def _readme(self): return 'x\n'+m.PROGRESS_START+'\nold\n'+m.PROGRESS_END+'\ny\n'
    def test_block_with_marker_is_refused(self):
        with self.assertRaises(ValueError): m.update_readme_progress(self._readme(),'hi '+m.PROGRESS_END)
    def test_ordinary_block_still_updates(self):
        out=m.update_readme_progress(self._readme(),'new')
        self.assertIn('new',out); self.assertEqual(m.update_readme_progress(out,'new'),out)

if __name__=='__main__': unittest.main()
