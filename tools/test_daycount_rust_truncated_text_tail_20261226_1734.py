
import sys, types, unittest, struct
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())

_eng=types.ModuleType('evm_amount_scale')
class _Machine: pass
class _Unmodelled(Exception): pass
_eng.Machine=_Machine; _eng.Unmodelled=_Unmodelled
_SIZE=[1]
class _Image:
 def __init__(self,data): self.sec={'.text.node115_date_from_ce_days':(0,64,_SIZE[0])}
_eng.Image=_Image
sys.modules.setdefault('evm_amount_scale',_eng)
sys.modules.setdefault('daycount115_static',types.ModuleType('daycount115_static'))
_cap=types.ModuleType('capstone')
class _Insn: address=0x100000; size=1; mnemonic='ret'; operands=[]
class _Cs:
 def __init__(self,*a): self.detail=False
 def disasm(self,body,va): return [_Insn()]
_cap.Cs=_Cs; _cap.CS_ARCH_X86=0; _cap.CS_MODE_64=0; _cap.CS_OP_REG=1; _cap.CS_OP_IMM=2; _cap.CS_OP_MEM=3
sys.modules.setdefault('capstone',_cap)
import daycount115_rust as m
import tempfile, os
class Tail(unittest.TestCase):
 def run_obj(self,size):
  _SIZE[0]=size
  d=bytearray(65); d[:6]=b'\x7fELF\x02\x01'; struct.pack_into('<HH',d,16,1,62); d[64]=0xc3
  fd,p=tempfile.mkstemp(); os.write(fd,bytes(d)); os.close(fd)
  try: return m.own_machine(p,lambda rows,mem,regs:(rows,mem))
  finally: os.unlink(p)
 def test_truncated(self):
  with self.assertRaises(ValueError): self.run_obj(0x40)
 def test_complete(self):
  _rows,body,_ins=self.run_obj(1); self.assertEqual(body,b'\xc3')
if __name__=="__main__": unittest.main()
