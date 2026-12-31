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

m=load('level_stats_formatter_115')
class T(unittest.TestCase):
    def test_out_len_below_output_is_refused(self):
        with self.assertRaises(ValueError):
            m.format_levels(0,[],out="abc",out_len=0)
    def test_consistent_out_len_still_formats(self):
        out=m.format_levels(0,[],out="abc",out_len=3)
        self.assertTrue(out.startswith("abcLevel Files"))

if __name__=='__main__': unittest.main()
