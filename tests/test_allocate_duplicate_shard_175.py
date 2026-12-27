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

m=load('allocate_115')
class T(unittest.TestCase):
    def test_duplicate_refused(self):
        s=m.Shard(0x1000,64)
        with self.assertRaises(ValueError):
            m.Allocator(field40=1<<20,shift=1,shards=[s,s])
        a=m.Allocator(field40=1<<20,shift=1,shards=[s,m.Shard(0x2000,64)])
        a.shards[1]=s
        with self.assertRaises(ValueError): a.allocate(8,cpuid=1)
    def test_single_still_works(self):
        a=m.Allocator(field40=1<<20,shift=0,shards=[m.Shard(0x1000,64)])
        self.assertEqual(a.allocate(8,cpuid=1),0x1000)

if __name__=='__main__': unittest.main()
