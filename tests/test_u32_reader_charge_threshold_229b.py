import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import sys,types
_eng=types.ModuleType('evm_amount_scale')
class _Machine: pass
_eng.Machine=_Machine; sys.modules['evm_amount_scale']=_eng
_ns=types.ModuleType('numeric_selector115_rust')
class _NoExt: pass
_ns.NoExternalMemory=_NoExt; sys.modules['numeric_selector115_rust']=_ns
_nat=types.ModuleType('u32_varint_reader_static')
_nat.fast_marker_outcome=lambda marker:{'consumed':1,'outcome':'value'}
_nat.slow_outcome=lambda marker,length:{'consumed':length,'outcome':'value'}
sys.modules['u32_varint_reader_static']=_nat
_f=types.ModuleType('fde_extents'); _f.eh_frame_records=lambda d,*a:(None,[])
sys.modules['fde_extents']=_f
_cap=types.ModuleType('capstone'); _cap.Cs=object; _cap.CS_ARCH_X86=0; _cap.CS_MODE_64=0
sys.modules['capstone']=_cap
m=load('u32_reader115_rust')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.expected(b'\x01',1,0,0,charge=-4)
  with self.assertRaises(ValueError):
   m.expected(b'',0,0,0,threshold=-1)
 def test_ok(self):
  self.assertEqual(m.expected(b'\x01',0,0,0),[18,1,0,0,1,0,0])
  self.assertEqual(m.expected(b'\x01',1,3,0),[2,0,0,0,0,1,4])
