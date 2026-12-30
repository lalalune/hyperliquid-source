from pathlib import Path
from types import MappingProxyType
import sys,hashlib,json,struct
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import decimal_scaled_u64 as cpu
TARGET=ROOT/'artifacts/node/115/hl-node';SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CTX=cpu.INPUT;OUTER=CTX+0x10000;OUT=OUTER+0x1000
CASES=tuple(MappingProxyType(c) for c in [dict(start=0x2d25620,end=0x2d275c3,entry=0x2d25642,tag=0x10e8,extra=None,cold=(0x2d26226,0x2d2623f),sentinel=0x2d2569b,prepare=0x2d25712,skip=0x2d257bc),dict(start=0x5a07ec0,end=0x5a0871c,entry=0x5a07ee2,tag=0x10e8,extra=0x39c8,cold=(0x5a08563,0x5a0857c),sentinel=0x5a07f3b,prepare=0x5a07fce,skip=0x5a08351),dict(start=0x5a08720,end=0x5a08f7c,entry=0x5a08742,tag=0x1c58,extra=0x4538,cold=(0x5a08dc3,0x5a08ddc),sentinel=0x5a0879b,prepare=0x5a0882e,skip=0x5a08bb1)])
class Machine(cpu.Machine):
 def __init__(self,image):
  # The prelude runs on the exact pinned image type: a fake or
  # subclass image would fabricate the bytes being qualified.
  if type(image) is not cpu.Image:raise ValueError('exchange freeze image must be exact')
  super().__init__(image)
  self.af=False  # tri-state: AF is undefined (None) after shifts/rotates
 def alu(self,kind,left,right,bits):
  # AF is defined by add/adc/sub/sbb/cmp (carry/borrow out of bit 3,
  # including carry-in); the shared evaluator models only CF/ZF/SF/OF/PF.
  if left is None or right is None:self.af=None
  elif kind in (0,2,3,5,7):
   if kind in (2,3) and self.flags[0] is None:self.af=None
   else:
    carry=int(self.flags[0]) if kind in (2,3) else 0
    if kind in (0,2):self.af=((left&0xF)+(right&0xF)+carry)>0xF
    else:self.af=(left&0xF)<(right&0xF)+carry
  elif kind in (1,4,6):self.af=None  # AF undefined after OR/AND/XOR (Intel SDM)
  return super().alu(kind,left,right,bits)
 def _poison_shld(self,insn,key,bits):
  # AF is undefined after SHLD/SHRD with a nonzero masked count (Intel SDM).
  if len(key)==2 and key[1] in (0xa4,0xa5,0xac,0xad):
   count=self.image.data[insn.off+insn.size-1] if key[1] in (0xa4,0xac) else self.get(cpu.RCX,8)
   if count is None or count&(63 if bits==64 else 31):self.af=None
 def shift(self,kind,value,count,bits):
  if kind==1 and type(kind) is not int:raise ValueError('outside selected ROR64 domain')
  if kind!=1:
   result=super().shift(kind,value,count,bits)
   if value is None or count is None or count&(63 if bits==64 else 31):self.af=None  # AF undefined after shifts (Intel SDM)
   return result
  # The selected ROR64 arm reads exact native operands and the
  # exact 5-flag list: a bool/subclass value rotated as 0/1 and a
  # short flags list crashed raw mid-store.
  if type(value) is not int or type(count) is not int or type(bits) is not int:raise ValueError('outside selected ROR64 domain')
  if type(self.flags) is not list or len(self.flags)!=5:raise ValueError('exchange freeze flags must be an exact 5-list')
  # Selected ROR64 immediates only; count3 is the actual corruption control.
  # Intel SDM Vol2B RCL/RCR/ROL/ROR: CF=MSB, OF undefined for count>1,
  # other modeled flags unchanged. No shared evaluator change.
  # The rotated operand is a qword register value: a spelling
  # outside u64 would wrap its high bits into the result (and
  # set CF from a bit no qword holds) instead of refusing.
  if bits!=64 or count not in (3,4) or type(value) is not int or not 0<=value<=cpu.U64:raise ValueError('outside selected ROR64 domain')
  result=((value>>count)|(value<<(64-count)))&cpu.U64
  self.flags=[bool(result>>63),self.flags[1],self.flags[2],None,self.flags[4]]  # ror leaves PF unchanged
  self.af=None  # AF undefined after ROR (Intel SDM)
  return result
 def two_byte(self,insn,key,bits,rexr,here):
  if len(key)==2 and key[1]==0xf4 and insn.wide16 and not insn.rep:
   # pmuludq xmm,xmm/m128: each qword lane multiplies the unsigned
   # low dwords of destination and source into a full 64-bit
   # product; high dwords are ignored and no flags are touched.
   # Plain 0F F4 is the 64-bit MMX form and F2/F3 is the mandatory
   # prefix, so both fall through to the shared refusal.  Memory
   # reads stay inside the bounds-checked prelude fields.
   reg=((self.image.data[insn.modrm]>>3)&7)|rexr
   operand=self.operand(insn)
   if operand[0]=='r':src=self.xmm[operand[1]]
   else:
    at=self.address(operand)
    if at%16:raise cpu.ToolError(f'unaligned 16-byte operand {at:#x}')
    lo,hi=self.load(at,8),self.load(at+8,8)
    src=None if lo is None or hi is None else struct.pack('<QQ',lo,hi)
   if src is None or self.xmm[reg] is None:
    self.xmm[reg]=None;return
   dest=struct.unpack('<QQ',self.xmm[reg]);other=struct.unpack('<QQ',src)
   self.xmm[reg]=struct.pack('<QQ',(dest[0]&0xFFFFFFFF)*(other[0]&0xFFFFFFFF),(dest[1]&0xFFFFFFFF)*(other[1]&0xFFFFFFFF))
   return
  result=super().two_byte(insn,key,bits,rexr,here);self._poison_shld(insn,key,bits);return result
 def bounds(self,a,n,write=False):
  # Bounds are over exact native addresses/sizes and one of the
  # pinned lane cases: a bool/float address aliased a field, a
  # truthy non-bool write flag silently swapped the role set, and
  # a fabricated case dict widened the readable fields.
  if type(a) is not int or type(n) is not int or n<=0 or type(write) is not bool:raise ValueError('outside exchange prelude fields')
  if not any(self.case is c for c in CASES):raise ValueError('outside exchange prelude fields')
  c=self.case;roles=[(cpu.STACK,0x200),(OUT,8)]
  if not write:
   roles += [(CTX+c['tag'],4),(CTX+c['tag']+8,8),(OUTER,4)]
   if c['extra'] is not None:roles.append((CTX+c['extra'],8))
  if not any(lo<=a and a+n<=lo+size for lo,size in roles):raise ValueError('outside exchange prelude fields')
 def load(self,a,n):self.bounds(a,n);return super().load(a,n)
 def reload(self,r,a,n):
  # Registers are exact native indices: a bool register aliased
  # r1 and a str/out-of-range register crashed raw mid-load.
  if type(r) is not int or not 0<=r<16:raise ValueError('outside exchange prelude fields')
  self.bounds(a,n);return super().reload(r,a,n)
 def store(self,a,n,v):
  # A stored word is exact (or None for unknown) and fits its
  # width: a bool aliased 1, a wide value silently truncated,
  # and a float crashed raw instead of refusing.
  self.bounds(a,n,True)
  if v is not None and (type(v) is not int or not 0<=v<(1<<(8*n))):raise ValueError('outside exchange prelude fields')
  return super().store(a,n,v)
 def spill(self,a,r,n):
  if type(r) is not int or not 0<=r<16:raise ValueError('outside exchange prelude fields')
  self.bounds(a,n,True);return super().spill(a,r,n)
 def call(self,*args):raise ValueError('exchange prelude helper execution forbidden')
def put(m,a,v,n=8):
 # A field store is an exact native word at an exact address: a
 # bool/float/subclass value or an out-of-width value crashed raw
 # (or aliased the field) instead of refusing.
 if type(m) is not Machine or type(a) is not int or type(v) is not int or type(n) is not int or n not in (1,2,4,8) or not 0<=v<(1<<(8*n)):raise ValueError('exchange freeze field must be an exact native word')
 for j,b in enumerate(v.to_bytes(n,'little')):m.mem[a+j]=b
def _word(value,bits,name):
 # Fields are native words (outer/tag dwords, height/target
 # qwords): wide spellings wrap, bool/float/int-subclass
 # spellings refuse instead of aliasing the field value.
 if type(value) is not int:raise ValueError(f'exchange freeze {name} must be an exact integer')
 return value&((1<<bits)-1)
def _lane(which):
 if type(which) is not int or which not in (0,1,2):raise ValueError('exchange freeze lane must be 0, 1 or 2')
 return which
def _cadence(which,cadence):
 if which==0:return None
 if type(cadence) is not int or not 1<=cadence<=cpu.U64:raise ValueError('positive secondary cadence required')
 return cadence
def evaluate(image,which,outer_tag,tag,height,freeze_target,cadence):
 which=_lane(which);c=CASES[which]
 outer_tag=_word(outer_tag,32,'outer tag');height=_word(height,64,'height')
 if tag is not None:tag=_word(tag,32,'freeze tag')
 if freeze_target is not None:freeze_target=_word(freeze_target,64,'freeze target')
 if c['extra'] is not None:cadence=_cadence(which,cadence)
 m=Machine(image);m.case=c
 m.set_reg(cpu.RSI,CTX);m.set_reg(cpu.R15,height);m.set_reg(cpu.RSP,cpu.STACK)
 if which==0:m.set_reg(cpu.R13,OUTER);m.set_reg(cpu.R14,OUT)
 else:m.set_reg(cpu.R14,OUTER);m.set_reg(cpu.RBX,OUT)
 if tag is not None:put(m,CTX+c['tag'],tag,4)
 if freeze_target is not None:put(m,CTX+c['tag']+8,freeze_target)
 put(m,OUTER,outer_tag,4);put(m,OUT,0x55)
 if c['extra'] is not None:put(m,CTX+c['extra'],cadence)
 m.pc=c['entry']
 for _ in range(96):
  if m.pc in c['cold']:return 'X',m.seen
  if m.pc==c['sentinel']:
   if m.load(OUT,8)!=1<<63:raise ValueError('sentinel word qualification')
   return 'R',m.seen
  if m.pc==c['skip']:return 'K',m.seen
  if m.pc==c['prepare']:
   request=m.get(cpu.RBX if which==0 else cpu.RBP,8)
   freeze=m.load(cpu.STACK+0xd8,1) if which==0 else m.get(cpu.R13,8)
   if request not in (0,1) or freeze not in (0,1):raise ValueError('undefined active flag byte')
   return f'P\t{request}\t{freeze}',m.seen
  if not c['entry']<=m.pc<c['prepare']:raise ValueError('escaped exchange prelude')
  m.step()
 raise ValueError('instruction bound')
def model(which,outer_tag,tag,height,target,cadence):
 which=_lane(which);outer_tag=_word(outer_tag,32,'outer tag');height=_word(height,64,'height')
 if tag is not None:tag=_word(tag,32,'freeze tag')
 # The freeze target is read only on the armed (tag == 1) arm,
 # and the secondary cadence only when preparation was not
 # already requested; unread fields stay unread.
 if tag==1:target=_word(target,64,'freeze target')
 fixed=height%10000==0;past=tag==1 and target<height
 if not fixed and past:return 'X'
 if outer_tag==2:return 'R'
 if past:return 'X'
 equal=tag==1 and target==height;requested=fixed or equal
 if requested or which!=0 and height%_cadence(which,cadence)==0:return f'P\t{int(requested)}\t{int(equal)}'
 return 'K'
if __name__=='__main__':
 b=TARGET.read_bytes();assert hashlib.sha256(b).hexdigest()==SHA;i=cpu.Image(b)
 for which in range(3):
  for outer,tag,height,target,cadence in [(2,1,10000,9999,7),(0,1,10000,9999,7),(2,1,10001,10000,7),(0,0,1000,cpu.U64,1000),(0,1,10001,10001,7),(0,0,1<<32,cpu.U64,1<<32)]:
   a,_=evaluate(i,which,outer,tag,height,target,0 if which==0 else cadence);assert a==model(which,outer,tag,height,target,cadence),(which,outer,tag,height,target,a)
  a,_=evaluate(i,which,2,None,10000,None,1);assert a=='R'
 print('exchange periodic-first, outer-tag handoff, repeated past-target gate and dual-width secondary cadence PASS')
