import unittest
import group_sum_getter_115 as m
class Field28Width(unittest.TestCase):
 def test_wide_field28_wraps(self):
  seen=[]
  obj={"addr":0x1000,"field10":{"addr":0x2000,"field8c0":9},
       "vec_begin":0,"vec_end":0,"field70":1,
       "inline_descs":[(1,[{"field28":(1<<64)+5}])],"vec_descs":[]}
  total=m.group_sum(obj,lambda *a:seen.append(a) or 3)
  self.assertEqual(total,3)
  self.assertEqual(seen[0][3],5)
if __name__=="__main__": unittest.main()
