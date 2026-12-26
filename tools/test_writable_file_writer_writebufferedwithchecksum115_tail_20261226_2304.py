import hashlib, json, struct, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import writable_file_writer_writebufferedwithchecksum115 as m
class Tail(unittest.TestCase):
 def _run(self,rels,records=None,body=None):
  start=0x1000; body=bytes(range(64)) if body is None else body
  records=[{"start":start,"end":start+len(body)}] if records is None else records
  with tempfile.TemporaryDirectory() as td:
   root=Path(td); (root/Path(m.CENSUS_PATH).parent).mkdir(parents=True)
   (root/m.CENSUS_PATH).write_text(json.dumps({"records":records}))
   p=root/"bin"; p.write_bytes(body)
   m.ROOT=root; m._bin_path=lambda: p; m._va_to_off=lambda va: va-start
   case={"kind":"census_fn","payload":{"start":hex(start),"relocations":rels}}
   return m._binding_outcome(case)
 def test_truncated(self):
  with self.assertRaisesRegex(ValueError,"truncated"): self._run([{"offset":64,"width":4}])
  with self.assertRaisesRegex(ValueError,"truncated"): self._run([{"offset":-4,"width":4}])
  with self.assertRaisesRegex(ValueError,"overlapping"): self._run([{"offset":4,"width":4},{"offset":4,"width":4}])
  with self.assertRaisesRegex(ValueError,"truncated"): self._run([{"offset":0,"width":4,"relaxation":"gotpcrelx-mov-lea"}])
  dup=[{"start":0x1000,"end":0x1040},{"start":0x1000,"end":0x1040}]
  with self.assertRaisesRegex(ValueError,"duplicate"): self._run([],records=dup)
 def test_complete(self):
  body=bytearray(range(64)); body[2]=0x8D
  out=self._run([{"offset":4,"width":4,"relaxation":"gotpcrelx-mov-lea"}],body=bytes(body))
  self.assertEqual(out["body_sha256"],hashlib.sha256(bytes(body)).hexdigest())
  self.assertNotEqual(out["source_sha256"],out["body_sha256"])

if __name__=='__main__': unittest.main()
