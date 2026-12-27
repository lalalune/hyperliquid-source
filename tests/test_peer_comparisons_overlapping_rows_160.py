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
m=load('peer_comparisons')
def packet(rows):
    return {'packets':[{'work_item':'w','rows':rows}]}
def row(s,e): return {'start':hex(s),'end':hex(e),'registered_exact':[]}
class T(unittest.TestCase):
    def test_overlapping_rows_are_refused(self):
        with self.assertRaises(ValueError): m.validate_overlap(packet([row(0x1000,0x1100),row(0x1080,0x1180)]))
    def test_adjacent_rows_still_validate(self):
        self.assertEqual(len(m.validate_overlap(packet([row(0x1000,0x1100),row(0x1100,0x1200)]))),2)

if __name__=='__main__': unittest.main()
