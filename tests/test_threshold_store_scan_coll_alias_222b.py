import unittest
import os,sys;sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from _load import load
m=load("threshold_store_115")
class T(unittest.TestCase):
 def test_alias_refused_before_mutation(self):
  shared=[(0,{"flag":0,"value":5}),(0,{"flag":0,"value":6})]
  obj=m.make_obj(f30=10,scan_extra=2)
  obj["coll_inline"]=shared;obj["scan_inline"]=shared
  with self.assertRaises(m.ThresholdStoreError): m.recompute(obj)
  self.assertEqual(shared,[(0,{"flag":0,"value":5}),(0,{"flag":0,"value":6})])
 def test_ok_control(self):
  obj=m.make_obj(f30=10,scan_extra=1,scan_inline=[(0,{"flag":0,"value":5})])
  m.recompute(obj);self.assertEqual([r[1]["value"] for r in m.collection(obj)],[5])
