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

m=load('freeze_snapshot_115')
class T(unittest.TestCase):
    def test_non_qword_target_refused(self):
        with self.assertRaisesRegex(ValueError,"target"):
            m.direct_calls(b"",-1)
        with self.assertRaisesRegex(ValueError,"target"):
            m.direct_calls(b"",1<<64)
    def test_frame_still_works(self):
        self.assertEqual(m.frame([{"start":0x1000,"end":0x1100}],0x1050),0x1000)

if __name__=='__main__': unittest.main()
