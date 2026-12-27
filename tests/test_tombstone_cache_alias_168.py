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

m=load('fragmented_range_tombstones_115')
FIELDS={"+0xc58":0,"+0x10":0,"+0x31":0,"+0x6c":0,"+0x60":0}
class T(unittest.TestCase):
    def test_returning_old_cache_is_refused(self):
        old=m.TombstoneCache(ready=True)
        owner=m.Owner(dict(FIELDS),old_cache=old)
        with self.assertRaises(ValueError):
            m.construct_fragmented_range_tombstones(owner,lambda it: old,{})
        self.assertIs(owner.cache,old); self.assertTrue(old.ready)
    def test_fresh_cache_still_installs(self):
        owner=m.Owner(dict(FIELDS),old_cache=None)
        fresh=m.TombstoneCache()
        trace,new=m.construct_fragmented_range_tombstones(owner,lambda it: fresh,{})
        self.assertIs(new,fresh); self.assertIs(owner.cache,fresh)

if __name__=='__main__': unittest.main()
