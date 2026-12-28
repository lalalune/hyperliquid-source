import unittest
import os,sys;sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from _load import load
m=load("two_flag_lazy_init_115")
class T(unittest.TestCase):
 def test_delegate_runs_when_on170_throws(self):
  obj={"first":object(),"field20":1,"field10":7};calls=[]
  def boom(o): calls.append("170");raise RuntimeError("down")
  with self.assertRaises(RuntimeError):
   m.callback(obj,1,boom,lambda o:calls.append("delegate"))
  self.assertEqual(calls,["170","delegate"])
 def test_ok_control(self):
  obj={"first":object(),"field20":1,"field10":7};calls=[]
  m.callback(obj,1,lambda o:calls.append("170"),lambda o:calls.append("delegate"))
  self.assertEqual(calls,["170","delegate"])
