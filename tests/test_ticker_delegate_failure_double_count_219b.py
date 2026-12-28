import importlib,importlib.util,os,sys,types,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m=load('statistics_shard_record_115')
class T(unittest.TestCase):
 def _total(self,s): return sum(sh.tickers[3] for sh in s.shards)
 def test_bad(self):
  calls=[]
  class D:
   def record_ticker(self,*a):
    calls.append(a)
    if len(calls)==1: raise RuntimeError('delegate failed')
  s=m.StatisticsImpl(delegate=D()); seed=m.ThreadSeed(b'12345678')
  with self.assertRaises(RuntimeError): s.record_ticker(3,5,-1,seed)
  self.assertEqual(self._total(s),0)  # failed transition rolled back
  self.assertTrue(s.record_ticker(3,5,-1,seed))  # retry
  self.assertEqual(self._total(s),5)  # counted once, not twice
  self.assertEqual(len(calls),2)
 def test_ok(self):
  calls=[]
  class D:
   def record_ticker(self,*a): calls.append(a)
  s=m.StatisticsImpl(delegate=D())
  self.assertTrue(s.record_ticker(3,7,4,None))
  self.assertEqual(self._total(s),7); self.assertEqual(len(calls),1)
