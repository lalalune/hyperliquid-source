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

m=load('chain_histogram_snapshot_115')
class Evil:
    def __init__(self,key): self.key=key; self.reads=0; self._next=None
    @property
    def next(self):
        self.reads+=1
        if self.reads>10: raise RuntimeError("walk did not terminate")
        return self._next
    @next.setter
    def next(self,v): self._next=v
def rep(buckets):
    return m.HashLinkListRep(buckets,None,None,0,lambda:4096)
class T(unittest.TestCase):
    def test_cyclic_chain_is_refused(self):
        a,b=Evil(1),Evil(2); a.next=b; b.next=a
        with self.assertRaises(ValueError):
            m.rebuild_and_report(rep([a]),None,m.ThreadSeed(b"12345678"),lambda x,y:(x>y)-(x<y))
    def test_acyclic_chain_still_rebuilds(self):
        a=m.ChainNode(2,m.ChainNode(1))
        it,hist,txt=m.rebuild_and_report(rep([a]),None,m.ThreadSeed(b"12345678"),lambda x,y:(x>y)-(x<y))
        self.assertEqual(it["index"].chains[0],[1,2])

if __name__=='__main__': unittest.main()
