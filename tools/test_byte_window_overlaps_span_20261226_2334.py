import struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_U=1<<64
import json
import byte_window_overlaps as m
def _collect(reg):
 return m.collect(lambda p: reg if p==m.REG else None)
class Span(unittest.TestCase):
 def test_wrap(self):
  reg=json.dumps({'schema_version':1,'windows':[{'id':'w','target':'node115','start':_U-16,'end':_U+16}]})
  with self.assertRaises(SystemExit): _collect(reg)
 def test_data_wrap(self):
  reg=json.dumps({'schema_version':1,'windows':[],'data_windows':[{'id':'d','target':'node115','address':_U-16,'size':32}]})
  with self.assertRaises(SystemExit): _collect(reg)
 def test_complete(self):
  reg=json.dumps({'schema_version':1,'windows':[{'id':'w','target':'node115','start':4096,'end':8192}]})
  self.assertEqual(len(_collect(reg)),1)

if __name__=='__main__': unittest.main()
