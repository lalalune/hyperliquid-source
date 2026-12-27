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

m=load('object_release_51c70_115')
class T(unittest.TestCase):
    def test_duplicate_refused(self):
        with self.assertRaises(ValueError):
            m.ReleaseObject("o",head="a",single="a")
        obj=m.ReleaseObject("o",head="a",elements=["b"],buffer="buf",capacity_slots=1)
        obj.elements=["a"]
        with self.assertRaises(ValueError): m.release_object(obj)
    def test_distinct_still_works(self):
        obj=m.ReleaseObject("o",head="a",single="s",elements=["b"],buffer="buf",capacity_slots=1)
        ev=m.release_object(obj)
        self.assertEqual([e[0] for e in ev],["release","release","delete_buffer","release_tail"])

if __name__=='__main__': unittest.main()
