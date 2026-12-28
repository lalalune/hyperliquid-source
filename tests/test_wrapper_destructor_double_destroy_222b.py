import unittest
import os,sys;sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from _load import load
m=load("wrapper_destructor_55a20_115")
class T(unittest.TestCase):
 def test_second_destroy_refused(self):
  w=m.Wrapper(m.Subobject(m.DERIVED_DESTRUCTOR,field_48="a",field_38="b"))
  self.assertEqual(m.destroy(w,lambda x:None),"inlined")
  self.assertEqual(w.released,["a","b"])
  with self.assertRaises(ValueError): m.destroy(w,lambda x:None)
  self.assertEqual(w.released,["a","b"])
 def test_dispatch_control(self):
  w=m.Wrapper(m.Subobject(0x1234));calls=[]
  self.assertEqual(m.destroy(w,calls.append),"dispatched");self.assertEqual(calls,[w])
