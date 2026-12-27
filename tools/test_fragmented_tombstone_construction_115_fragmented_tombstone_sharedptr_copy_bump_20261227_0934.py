import unittest
import fragmented_tombstone_construction_115 as m
class CopyBump(unittest.TestCase):
 def test_second_copy_sees_first_bump(self):
  fl=m.FragmentList(0x1000,0x2000,[1])
  sp=m.SharedPtr(fl,ctrl=123,use_count=1)
  a=m.ctor_list(sp,0x10,5,None,0)
  b=m.ctor_list(sp,0x10,5,None,0)
  self.assertEqual((a.holder_use_count,b.holder_use_count,sp.use_count),(2,3,3))
 def test_null_ctrl_copy_unchanged(self):
  sp=m.SharedPtr(None,ctrl=None,use_count=0,weak_count=0)
  self.assertEqual(sp.copy().use_count,0)
if __name__=="__main__": unittest.main()
