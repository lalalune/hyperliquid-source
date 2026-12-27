import struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_U=1<<64
import census_evidence as m
class Span(unittest.TestCase):
 def test_wrap(self):
  with self.assertRaisesRegex(ValueError,"extent"):
   m._check_row({'id':'w','start':_U-16,'end':_U+16,'target':'other'},'x')
 def test_complete(self):
  m._check_row({'id':'w','start':4096,'end':8192,'target':'other'},'x')

if __name__=='__main__': unittest.main()
