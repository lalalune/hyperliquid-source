import unittest
import os,sys;sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from _load import load
m=load("table_entry_8ce30_115")
class T(unittest.TestCase):
 def test_empty_malformed_index_refused(self):
  empty=[];owner={"table_begin_0x988":empty,"table_end_0x990":empty}
  for bad in ("0",True,1.0):
   with self.assertRaises(ValueError): m.table_entry(owner,bad)
 def test_ok_control(self):
  empty=[];owner={"table_begin_0x988":empty,"table_end_0x990":empty}
  self.assertIsNone(m.table_entry(owner,0))
  owner={"table_begin_0x988":[11,22],"table_end_0x990":[0]}
  self.assertEqual(m.table_entry(owner,1),22)
