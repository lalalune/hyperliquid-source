import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('hash_table_find_insert_115')
class T(unittest.TestCase):
 def test_bad(self):
  table=m.Table(4)
  def policy(count,size,extra):
   m.find_or_insert(table,b'k',5,lambda c,s,e:(False,c))
   return (False,count)
  node,inserted=m.find_or_insert(table,b'k',5,policy)
  self.assertFalse(inserted); self.assertEqual(table.size,1)
  self.assertEqual(len(table.nodes_in_order()),1)
 def test_ok(self):
  table=m.Table(4)
  node,inserted=m.find_or_insert(table,b'k',5,lambda c,s,e:(False,c))
  self.assertTrue(inserted); self.assertEqual(table.size,1)
  again,inserted=m.find_or_insert(table,b'k',5,lambda c,s,e:(False,c))
  self.assertIs(again,node); self.assertFalse(inserted)
