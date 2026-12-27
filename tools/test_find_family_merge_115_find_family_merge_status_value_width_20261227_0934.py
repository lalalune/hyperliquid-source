import unittest
import find_family_merge_115 as m
class Width(unittest.TestCase):
 def test_status_bytes_wrap(self):
  s=m.Status(256,257,None,258)
  self.assertEqual((s.code,s.subcode,s.severity),(0,1,2))
  self.assertTrue(s.is_ok())
 def test_value_fields_wrap(self):
  v=m.Value(code=1<<32,has_value=256,field28=(1<<32)+2,flag2c=257,field30=1<<64)
  self.assertEqual((v.code,v.has_value,v.field28,v.flag2c,v.field30),(0,0,2,1,0))
 def test_in_range_unchanged(self):
  v=m.Value(code=0x01020304,has_value=1,field28=2,flag2c=1,field30=5)
  self.assertEqual((v.code,v.has_value,v.field28,v.flag2c,v.field30),(0x01020304,1,2,1,5))
if __name__=="__main__": unittest.main()
