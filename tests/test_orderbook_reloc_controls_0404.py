import importlib.util, pathlib, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("v", ROOT/"research/work-items/RE-006-node115-agy-orderbook-relocation-fields/verify.py")
v=importlib.util.module_from_spec(spec); spec.loader.exec_module(v)
class T(unittest.TestCase):
 def test_controls_reject(self):
  tb=bytes(range(32)); fields=[{"offset":8,"kind":4}]
  v.check_window(tb,tb,fields)
  for bad in (bytes([tb[0]^1])+tb[1:], tb[:8]+bytes([tb[8]^1])+tb[9:], tb[:-1]):
   with self.assertRaises(SystemExit): v.check_window(bad,tb,fields)
  with self.assertRaises(SystemExit): v.check_window(tb,bytes(range(1,33)),fields)
if __name__=="__main__": unittest.main()
