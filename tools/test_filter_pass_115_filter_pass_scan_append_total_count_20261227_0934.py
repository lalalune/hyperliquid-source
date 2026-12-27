import unittest
import filter_pass_115 as m
class AppendArm(unittest.TestCase):
 def _obj(self,inline,heap):
  obj=m.PassObject(cursor=1,inline_slots=[(1,0x1000)],heap_slots=[],
                   elements={(0x1000,0):m.Element(7,0,8,0,8)})
  obj.scan_inline=list(inline); obj.scan_heap=list(heap)
  obj.scan_heap_capacity=max(len(heap),1)
  return obj
 def test_heap_records_force_heap_append(self):
  obj=self._obj([],[(0,1)]*9)
  m.filter_pass(obj,lambda *a:False)
  self.assertEqual(obj.scan_inline,[])
  self.assertEqual(obj.scan_records[-1],(0,7))
  self.assertEqual(len(obj.scan_heap),10)
 def test_small_scan_still_inline(self):
  obj=self._obj([(0,1)]*7,[])
  m.filter_pass(obj,lambda *a:False)
  self.assertEqual(obj.scan_inline[-1],(0,7))
if __name__=="__main__": unittest.main()
