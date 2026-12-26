import hashlib, json, struct, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import writable_file_writer_append115 as m
class Tail(unittest.TestCase):
 def _run(self,rels,body=None):
  body=bytes(range(256))[:m.COLD_FDE_END-m.COLD_ADDR] if body is None else body
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/"bin"; p.write_bytes(body)
   m._bin_path=lambda: p; m._va_to_off=lambda va: va-m.COLD_ADDR
   return m._binding_outcome({"kind":"census_cold","payload":{"relocations":rels}})
 def test_truncated(self):
  n=m.COLD_FDE_END-m.COLD_ADDR
  with self.assertRaisesRegex(ValueError,"truncated"): self._run([{"offset":n,"width":4}])
  with self.assertRaisesRegex(ValueError,"truncated"): self._run([{"offset":-4,"width":4}])
  with self.assertRaisesRegex(ValueError,"overlapping"): self._run([{"offset":4,"width":4},{"offset":6,"width":4}])
  with self.assertRaisesRegex(ValueError,"truncated"): self._run([],body=b"short")
 def test_complete(self):
  out=self._run([{"offset":4,"width":4}])
  body=bytes(range(256))[:m.COLD_FDE_END-m.COLD_ADDR]
  self.assertEqual(out["body_sha256"],hashlib.sha256(body).hexdigest())
  self.assertNotEqual(out["source_sha256"],out["body_sha256"])

if __name__=='__main__': unittest.main()
