import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import sys,types
_eng=types.ModuleType('evm_amount_scale')
_eng.BUFFER=0x10000; _eng.MASK=(1<<64)-1; _eng.RSP=0; _eng.STACK_TOP=0x20000
_eng.RET_MAGIC=0x1234; _eng.RBX=1; _eng.RBP=2; _eng.R12=3; _eng.R13=4
_eng.R14=5; _eng.R15=6; _eng.RDI=7; _eng.RSI=8; _eng.RDX=9
class _Unmodelled(Exception): pass
_eng.Unmodelled=_Unmodelled; sys.modules['evm_amount_scale']=_eng
_nat=types.ModuleType('numeric_selector_static')
_nat.numeric_projection=lambda payload,p,table:{'tag':7,'copied_bytes_hex':payload.hex()}
sys.modules['numeric_selector_static']=_nat
_f=types.ModuleType('fde_extents'); _f.eh_frame_records=lambda d,*a:(None,[])
sys.modules['fde_extents']=_f
m=load('numeric_selector115_rust')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.expected(b'ab',None,None,offset=-1)
  with self.assertRaises(ValueError): m.expected(b'ab',None,None,offset=8)
  with self.assertRaises(ValueError): m.evaluate(object(),b'ab',offset=-1)
 def test_ok(self):
  self.assertEqual(m.expected(b'ab',None,None,offset=7),[7,0,0x10007,2])
  self.assertEqual(m.expected(b'ab',None,None),[7,0,0x10000,2])
