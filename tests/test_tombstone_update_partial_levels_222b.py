import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('tablecache_tombstone_consumers_115')
class T(unittest.TestCase):
 def _iter(self):
  frag=m.Fragment(0,100,[50],[b'k'])
  return lambda recv,opts:m.FragmentedTombstoneIterator([frag],100)
 def test_bad(self):
  s1=m.CachedTombstoneState(0,b'old');s2=m.CachedTombstoneState(0,b'old');s2.max_seqnum=True
  with self.assertRaises(ValueError):
   m.update_range_tombstone_seqnums([(0,s1,10),(1,s2,10)],0,self._iter(),None,None)
  self.assertEqual(s1.max_seqnum,0)
 def test_ok(self):
  s1=m.CachedTombstoneState(0,b'old')
  self.assertEqual(m.update_range_tombstone_seqnums([(0,s1,10)],0,self._iter(),None,None),(1,True))
  self.assertEqual(s1.max_seqnum,50)
