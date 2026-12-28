import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import sys,types
_cpu=types.ModuleType('decimal_scaled_u64')
_cpu.INPUT=0x10000; _cpu.STACK=0x20000; _cpu.RETURN_MARK=0x30000
_cpu.U64=(1<<64)-1; _cpu.RAX=0; _cpu.RSP=4; _cpu.RDI=7; _cpu.RSI=6
_cpu.RCX=1; _cpu.RDX=2
class _Image: pass
class _Machine:
 def __init__(self,image): pass
class _Done(Exception):
 how='ret'
class _ToolError(Exception): pass
_cpu.Image=_Image; _cpu.Machine=_Machine; _cpu.Done=_Done
_cpu.ToolError=_ToolError
sys.modules['decimal_scaled_u64']=_cpu
m=load('varint_size_state_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaisesRegex(ValueError,'flag is only read'):
   m.evaluate(object(),1,0,0,flag=1)
 def test_ok(self):
  with self.assertRaisesRegex(ValueError,'size-state image'):
   m.evaluate(object(),1,0,0,flag=0)
