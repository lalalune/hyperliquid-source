import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('basic_stats_factory_115')
class T(unittest.TestCase):
 def test_bad(self):
  impl=m.StatisticsImpl(); impl.destroy()
  with self.assertRaises(ValueError): impl.append_options_record()
  self.assertEqual(impl.options_records,[])
 def test_ok(self):
  impl=m.StatisticsImpl(); before=len(impl.options_records)
  impl.append_options_record()
  self.assertEqual(len(impl.options_records),before+1)
