
import sys, types, unittest, struct
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())
_m=types.ModuleType('capstone')
_m.Cs=type('Cs',(),{'__init__':lambda s,*a:None,'disasm':lambda s,c,a:[]})
_m.CS_ARCH_X86=0
_m.CS_MODE_64=0
sys.modules.setdefault('capstone',_m)

import db_options_default_ctor115 as m
from unittest import mock
class Tail(unittest.TestCase):
 def scan(self,data,size):
  tva=m.CTOR_START-0x1000
  with mock.patch.object(m.subprocess,'check_output',return_value=b''), mock.patch.object(m,'_bin_path',return_value='/tmp/x'):
   return m._caller_scan(data,{'.text':(tva,0,size)})
 def test_truncated(self):
  with self.assertRaises(ValueError): self.scan(b'\x90'*16,0x100)
  with self.assertRaises(ValueError): m._read_va(b'\x90'*16,{'.text':(0x1000,0,0x100)},0x1000,64)
 def test_complete(self):
  body=bytearray(0x20); tva=m.CTOR_START-0x1000
  body[0:3]=b'\x48\x8d\x05'; struct.pack_into('<i',body,3,m.CTOR_START-(tva+7))
  self.assertEqual(self.scan(bytes(body),len(body))['lea_refs'],[tva])
  self.assertEqual(m._read_va(bytes(body),{'.text':(0x1000,0,0x20)},0x1000,4),bytes(body[:4]))
if __name__=="__main__": unittest.main()
