import hashlib, json, struct, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import sequential_file_reader_read115 as m
def _elf(phentsize=56,phnum=1,entry=None,total=None):
 hdr=bytearray(64); struct.pack_into("<Q",hdr,0x20,64)
 struct.pack_into("<HH",hdr,0x36,phentsize,phnum)
 if entry is None:
  entry=struct.pack("<IIQQQQQQ",1,5,0,0x400000,0x400000,0x100,0x100,0x1000)
 data=bytes(hdr)+entry
 return data if total is None else data[:total]
class Tail(unittest.TestCase):
 def _run(self,data):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td); (root/"artifacts"/"node"/"115").mkdir(parents=True)
   (root/"artifacts"/"node"/"115"/"hl-node").write_bytes(data)
   old=m.ROOT; m.ROOT=root
   try: return m._load_segments()
   finally: m.ROOT=old
 def test_truncated(self):
  with self.assertRaisesRegex(ValueError,"truncated"): self._run(b"\x7fELF")
  with self.assertRaisesRegex(ValueError,"truncated"): self._run(_elf(total=64+20))
  with self.assertRaisesRegex(ValueError,"truncated"): self._run(_elf(phentsize=32,entry=bytes(32)))
  bad=struct.pack("<IIQQQQQQ",1,5,0,0x400000,0x400000,0x10000,0x10000,0x1000)
  with self.assertRaisesRegex(ValueError,"truncated"): self._run(_elf(entry=bad))
 def test_complete(self):
  data=_elf()+bytes(0x100)
  self.assertEqual(self._run(data),[(0x400000,0,0x100)])

if __name__=='__main__': unittest.main()
