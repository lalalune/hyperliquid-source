import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import struct
m=load('arena_snapshot_refresh_5f07200_115')
def obj():
 o=bytearray(0x970)
 struct.pack_into('<Q',o,0x930,11); struct.pack_into('<Q',o,0x940,22)
 struct.pack_into('<Q',o,0x918,33); return o
class T(unittest.TestCase):
 def test_bad(self):
  o=obj(); saved=m.COPIES; m.COPIES=((0,0x958),)
  try:
   with self.assertRaises(ValueError): m.snapshot_refresh(o)
  finally: m.COPIES=saved
  self.assertEqual(struct.unpack_from('<Q',o,0x958)[0],0)
 def test_ok(self):
  o=obj(); m.snapshot_refresh(o)
  self.assertEqual(struct.unpack_from('<QQQ',o,0x958),(11,22,33))
