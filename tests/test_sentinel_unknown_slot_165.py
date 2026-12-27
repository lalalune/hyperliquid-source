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

m=load('sentinel_chain_dispatch_115')
class T(unittest.TestCase):
    def test_unknown_slot_is_refused(self):
        with self.assertRaises(ValueError):
            m.run_sentinel({"next":None},0x71)
    def test_known_slot_still_dispatches(self):
        node={"slot_id":1,"handler":lambda n:"hit","next":None}
        self.assertEqual(m.run_sentinel({"next":node},0x70),"hit")

if __name__=='__main__': unittest.main()
