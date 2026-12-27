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

m=load('drain_until_quiet_51d10_115')
class T(unittest.TestCase):
    def test_rebound_offset_never_calls_worker(self):
        obj=m.DrainObject(pending_qword=1)
        calls=[]; m.CALLEE_ARG_OFFSET=0
        with self.assertRaises(ValueError):
            m.drain_until_quiet(obj, lambda a: (calls.append(a), setattr(obj,'pending_qword',0)))
        self.assertEqual(calls,[]); m.CALLEE_ARG_OFFSET=0xA10
    def test_well_formed_drain_still_works(self):
        obj=m.DrainObject(pending_qword=1)
        seen=[]
        def worker(a):
            seen.append(a); obj.pending_qword=0
        tr=m.drain_until_quiet(obj,worker)
        self.assertEqual(seen,[0xA10]); self.assertEqual(tr.calls,1)

if __name__=='__main__': unittest.main()
