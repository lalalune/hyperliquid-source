import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('stats_emit_52020_115')
class T(unittest.TestCase):
 def test_bad(self):
  holder={}
  def produce(slot,field):
   holder['temp']=m.TempString(0x1000,10,False)
   return holder['temp']
  def emit(*a):
   holder['temp'].pointer=True
  events=[]
  self.assertEqual(m.stats_emit({"ptr_0x548":0x2000},produce,emit,events),"returned")
  self.assertIn("delete temp pointer size 11",events)
 def test_ok(self):
  events=[]
  produce=lambda slot,field: m.TempString(0x1000,10,False)
  self.assertEqual(m.stats_emit({"ptr_0x548":0x2000},produce,lambda *a:None,events),"returned")
  self.assertIn("delete temp pointer size 11",events)
