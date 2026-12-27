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

m=load('element_visit_reset_115')
class T(unittest.TestCase):
    def test_visit_rebind_refused(self):
        def visit(ptr): m.STEP=0x10
        try:
            with self.assertRaises(ValueError):
                m.element_visit_reset({0:9,8:0x1000,0x10:0x1300},visit)
        finally: m.STEP=0x180
    def test_pinned_still_works(self):
        seen=[]; obj={0:9,8:0x1000,0x10:0x1180}
        self.assertEqual(m.element_visit_reset(obj,seen.append),[0x1000])
        self.assertEqual((obj[0],obj[0x10]),(0,0x1000))

if __name__=='__main__': unittest.main()
