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

m=load('slot_replace_4cc80_115')
class BadHooks(m.RecordingHooks):
    def alloc(self,size):
        self.events.append(("alloc",size)); return object()
class T(unittest.TestCase):
    def test_non_node_alloc_is_refused(self):
        hooks=BadHooks(); slot=[None]
        with self.assertRaises(ValueError):
            m.slot_replace("owner",m.Key(0),1,2,slot,hooks)
        self.assertEqual(slot,[None])
        self.assertEqual([e[0] for e in hooks.events],["alloc"])
    def test_ordinary_replace_still_runs(self):
        hooks=m.RecordingHooks(); slot=[None]
        m.slot_replace("owner",m.Key(0),1,2,slot,hooks)
        self.assertIsInstance(slot[0],m.Node)

if __name__=='__main__': unittest.main()
