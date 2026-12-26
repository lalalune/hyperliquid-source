import hashlib, json, struct, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import switch_memtable115 as m
class Tail(unittest.TestCase):
 def test_read_truncated(self):
  secs={0x1000:(0,0x100)}
  with self.assertRaisesRegex(ValueError,"truncated"): m._read_va(bytes(0x80),secs,0x1070,0x20)
  with self.assertRaisesRegex(ValueError,"truncated"): m._read_va(bytes(0x100),secs,0x10F0,0x20)
  self.assertEqual(m._read_va(bytes(range(256)),secs,0x1004,4),bytes([4,5,6,7]))
 def test_lsda_truncated(self):
  secs={0x1000:(0,0x100)}
  with self.assertRaisesRegex(ValueError,"truncated"): m._parse_lsda(b"\xff",secs,0x1000)
  with self.assertRaisesRegex(ValueError,"truncated"): m._parse_lsda(b"\xff\xff\x01\x40\x01\x02",secs,0x1000)
  self.assertEqual(m._parse_lsda(b"\xff\xff\x01\x04\x01\x02\x00\x00",secs,0x1000),[(1,2,0,0)])
 def _fde(self,rels):
  size=m.END-m.COLD_START+16
  data=bytes(size); secs={m.COLD_START:(0,size)}
  recs=[{"start":m.START,"end":m.END,"relocations":rels,"symbol":m.SYMBOL,"member":m.MEMBER},
        {"start":m.COLD_START,"end":m.COLD_END,"relocations":[],"symbol":m.COLD_SYMBOL,"member":m.MEMBER}]
  with tempfile.TemporaryDirectory() as td:
   census=Path(td)/"census.json"; census.write_text(json.dumps({"records":recs}))
   class Fake:
    def __init__(self,*a): pass
    def resolve(self): return self
    @property
    def parents(self): return [self,self]
    def __truediv__(self,part): return census if part=="census.json" else self
   old=m.Path; m.Path=Fake
   try: return m._fde_hashes(data,secs)
   finally: m.Path=old
 def test_reloc_truncated(self):
  n=m.END-m.START
  with self.assertRaisesRegex(ValueError,"truncated"): self._fde([{"offset":n,"width":4,"kind":4}])
  with self.assertRaisesRegex(ValueError,"overlapping"): self._fde([{"offset":4,"width":4,"kind":4},{"offset":4,"width":4,"kind":4}])
 def test_reloc_complete(self):
  legs=self._fde([{"offset":4,"width":4,"kind":4}])
  self.assertTrue(any("source hash" in label for label,_ok,_d in legs))

if __name__=='__main__': unittest.main()
