"""Fail-closed controls for the unregistered #115 TaskLinks probe."""
import importlib.util
import json
from pathlib import Path
import unittest
P=Path(__file__).resolve().parents[1]/'research/work-items/RE-008-node115-consensus-high-task-links-drop'
spec=importlib.util.spec_from_file_location('task_links_probe',P/'verify.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class TaskLinksProbeTests(unittest.TestCase):
 def test_no_credit_for_partial_or_even_equal_structure(self):
  # Synthetic inputs, never a reconstructed source body.
  for body in (b'abc',b'ab',b'abcd',b'axc'):
   self.assertFalse(m.compare(body,b'abc',[])['credit'])
 def test_mutation_and_truncation_controls(self):
  for i in range(3):
   body=bytearray(b'abc');body[i]^=1
   self.assertFalse(m.compare(bytes(body),b'abc',[])['relocation_qualified'])
  self.assertFalse(m.compare(b'ab',b'abc',[])['extent_match'])
 def test_recorded_failure_and_target_identity(self):
  r=json.loads((P/'records.json').read_text())
  data=m.reader.target_data()
  self.assertEqual(m.digest(m.reader.va_bytes(data,m.START,m.END-m.START)),r['target_sha256_body'])
  self.assertEqual(m.compare(bytes.fromhex(r['source_hex']),bytes.fromhex(r['target_hex']),r['source_relocations']),r['comparison'])
  self.assertFalse(r['comparison']['credit'])
  self.assertGreaterEqual(m.START,0x4de6670)

class TaskLinksUnwindTests(unittest.TestCase):
 def setUp(self):
  import sys
  sys.path.insert(0,str(P));sys.path.insert(0,str(m.ROOT/'tools'))
  from unwind_compare_115 import parse_lsda
  self.parse=parse_lsda
  self.record=json.loads((P/'unwind.json').read_text())
 def decode(self,blob):
  return self.parse(blob,0,len(blob),lambda *args:None)
 def test_actual_lsda_distinguishes_arc_call(self):
  def landing(sites):
   return next((r[2] for r in sites if r[0]<=26<r[0]+r[1]),None)
  for side,want in [('target',None),('compiled',60)]:
   f=self.record[side]
   decoded=self.decode(bytes.fromhex(f['lsda']))
   self.assertEqual(landing(decoded['sites']),want)
   self.assertEqual([list(row) for row in decoded['sites']],f['sites'])
 def test_lsda_truncation_and_encoding_controls(self):
  blob=bytes.fromhex(self.record['compiled']['lsda'])
  for n in range(1,len(blob)):
   with self.assertRaises((ValueError,IndexError,AssertionError)):
    self.decode(blob[:n])
  changed=bytearray(blob);changed[0]=0
  with self.assertRaises((ValueError,AssertionError)):
   self.decode(bytes(changed))
 def test_landing_pad_mutation_is_observable(self):
  blob=bytearray.fromhex(self.record['compiled']['lsda'])
  # The second call-site's landing pad is at byte 11 in this ULEB128 table.
  self.assertEqual(blob[11],60)
  blob[11]^=1
  self.assertNotEqual(self.decode(bytes(blob))['sites'][1][2],60)

if __name__ == "__main__":
 unittest.main()
