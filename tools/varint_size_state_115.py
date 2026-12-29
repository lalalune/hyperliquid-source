from pathlib import Path
import sys,hashlib,json,struct
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import decimal_scaled_u64 as cpu
TARGET=ROOT/'artifacts/node/115/hl-node';SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
COUNTER=cpu.INPUT;VALUE=COUNTER+0x1000;OUT=COUNTER+0x2000;RECORD=COUNTER+0x3000
SITES=[(0x29360e0,0x293617b,64,'direct-rcx'),(0x58220e0,0x5822157,32,'inline'),(0x5822160,0x58221d7,32,'indirect'),(0x5822850,0x5822904,64,'direct-rdx'),(0x5822b90,0x5822c44,64,'direct-rdx')]
class Machine(cpu.Machine):
 def __init__(self,image):
  # Exact Image only: a subclass/fake spells the pinned bytes the
  # evaluator fetches, so its result need not be node #115's.
  if type(image) is not cpu.Image:raise ValueError('size-state image')
  self.counter=COUNTER
  super().__init__(image)
  self.af=False
 def alu(self,kind,left,right,bits):
  # AF is undefined after OR/AND/XOR (kinds 1/4/6) and TEST
  # (Intel SDM; OF/CF cleared, SF/ZF/PF from the result): poison
  # it instead of keeping the previous instruction's value, and
  # define it (bit-3 carry/borrow) for add/adc/sub/sbb/cmp.
  carry=int(self.flags[0]) if kind in (2,3) and self.flags[0] is not None else 0
  res=super().alu(kind,left,right,bits)
  if left is None or right is None or kind in (1,4,6):self.af=None
  elif kind in (0,2):self.af=(left&0xf)+(right&0xf)+carry>0xf
  else:self.af=(left&0xf)<(right&0xf)+carry
  return res
 def logic_flags(self,res,bits):
  super().logic_flags(res,bits)
  self.af=None  # undefined after TEST
 def step(self):
  # The parent's xor r,r shortcut and its unknown-operand TEST
  # paths (84/85, A8/A9 set flags=[None]*5 directly) bypass
  # alu()/logic_flags(); poison AF there too.
  insn=self.image.fetch(self.pc);data=self.image.data;key=insn.key
  xor_self=(isinstance(key,int) and key<0x40 and key&7<4 and key>>3==6
   and data[insn.modrm]>>6==3 and ((data[insn.modrm]>>3)&7)==(data[insn.modrm]&7)
   and ((insn.rex>>2)&1)==(insn.rex&1))
  super().step()
  if xor_self or key in (0x84,0x85,0xa8,0xa9):self.af=None
 def bounds(self,a,n,write=False):
  # Addresses/sizes are native integers and write is a plain flag:
  # a negative size qualified an address outside every role
  # (a+n shrinks back inside), a bool size aliased a 1-byte access,
  # and a truthy/falsy non-bool silently chose the role set. The
  # counter cell address itself is exact too: counter=True made
  # address 1 a qualified 8-byte field.
  if type(self.counter) is not int or type(a) is not int or type(n) is not int or n<0 or type(write) is not bool:raise ValueError('outside qualified size-state fields')
  roles=[(self.counter,8),(OUT,8),(cpu.STACK+120,16)]
  if not write:roles +=[(VALUE,8),(RECORD+0x10,8)]
  if not any(lo<=a and a+n<=lo+size for lo,size in roles):raise ValueError('outside qualified size-state fields')
 def load(self,a,n):self.bounds(a,n);return super().load(a,n)
 def reload(self,r,a,n):
  if type(r) is not int or not 0<=r<16:raise ValueError('size-state register')
  self.bounds(a,n);return super().reload(r,a,n)
 def store(self,a,n,v):
  self.bounds(a,n,True)
  if v is not None and type(v) is not int:raise ValueError('size-state store value')
  return super().store(a,n,v)
 def spill(self,a,r,n):
  if type(r) is not int or not 0<=r<16:raise ValueError('size-state register')
  self.bounds(a,n,True);return super().spill(a,r,n)
 def two_byte(self,insn,key,bits,rexr,here):
  if len(key)==2 and key[1]==0xf8 and insn.wide16 and not insn.rep and not any(b in (0xf0,0x67) for b in self.image.data[insn.off:insn.modrm-2]):
   # 66 0F F8 psubb: per-byte wrapping dest -= src128; a legacy
   # SSE m128 operand must be aligned (#GP), unknown stays unknown.
   # F0 lock is #UD here and 67h truncates the effective address
   # to 32 bits, which operand() does not model: both refused.
   reg=((self.image.data[insn.modrm]>>3)&7)|rexr;operand=self.operand(insn)
   if operand[0]=='r':src=self.xmm[operand[1]]
   else:
    at=self.address(operand)
    if at%16:raise cpu.ToolError('unaligned m128 source at %#x'%at)
    lo,hi=self.load(at,8),self.load(at+8,8)
    src=None if lo is None or hi is None else struct.pack('<QQ',lo,hi)
   dest=self.xmm[reg]
   self.xmm[reg]=None if dest is None or src is None else bytes((a-b)&0xff for a,b in zip(dest,src))
   return
  return super().two_byte(insn,key,bits,rexr,here)
 def call(self,*args):raise ValueError('all size-state calls forbidden')
def put(m,a,v,n=8):
 # Same exact spellings as the domain check: a bool value/width
 # wrote a qword no exact input named, into whatever object was
 # passed, and an out-of-width value crashed raw in to_bytes.
 # Setup writes stay inside the qualified fields evaluate seeds
 # (counter/OUT/stack slot, plus the read-role VALUE and record
 # counter cells): an arbitrary address, or one crossing a field
 # end, wrote memory no qualified access could name.
 if type(m) is not Machine or type(m.counter) is not int or type(a) is not int or type(v) is not int or type(n) is not int or not 1<=n<=8 or not 0<=v<1<<(8*n):raise ValueError('size-state put')
 roles=[(m.counter,8),(OUT,8),(cpu.STACK+120,16),(VALUE,8),(RECORD+0x10,8)]
 if not any(lo<=a and a+n<=lo+size for lo,size in roles):raise ValueError('size-state put')
 for j,b in enumerate(v.to_bytes(n,'little')):m.mem[a+j]=b
def evaluate(image,which,value,count,flag=0):
 # The site selector and the value/count/flag operands are exact
 # integers: which=-1 silently evaluated the last ABI site,
 # which=True aliased site 1, bool operands aliased 1, and a
 # float value crashed in put instead of refusing.
 if any(type(v) is not int for v in (which,value,count,flag)) or not 0<=which<len(SITES):raise ValueError('domain')
 a,b,width,abi=SITES[which]
 if not 0<=value<1<<width or not 0<=count<=cpu.U64 or not 0<=flag<=255:raise ValueError('domain')
 m=Machine(image);m.counter=RECORD+0x10 if abi=='inline' else COUNTER
 m.set_reg(cpu.RAX,0x1234);m.set_reg(cpu.RSP,cpu.STACK+128);m.set_reg(cpu.RDI,OUT)
 put(m,m.counter,count);put(m,OUT,0x55);put(m,cpu.STACK+128,cpu.RETURN_MARK)
 if abi.startswith('direct'):
  m.set_reg(cpu.RSI,COUNTER)
  if abi=='direct-rcx':m.set_reg(cpu.RCX,value);m.set_reg(cpu.RDX,flag)
  else:m.set_reg(cpu.RDX,value)
 else:
  m.set_reg(cpu.RSI,VALUE);m.set_reg(cpu.RDX,RECORD);put(m,VALUE,value)
  if abi=='indirect':put(m,RECORD+0x10,COUNTER)
 m.pc=a
 for _ in range(64):
  if m.pc==b-6:
   lea=image.data[image.file_offset(b-13):image.file_offset(b-13)+7]
   if lea[:3]!=bytes.fromhex('488d3d') or m.get(cpu.RDI,64)!=b-6+struct.unpack_from('<i',lea,3)[0]:raise ValueError('overflow boundary Location')
   if m.load(OUT,8)!=0x55:raise ValueError('error output changed')
   return f'P\t{m.load(m.counter,8)}',m.seen
  if not a<=m.pc<b:raise ValueError('escaped owner')
  try:m.step()
  except cpu.Done as end:
   if end.how!='ret' or m.get(cpu.RSP,64)!=cpu.STACK+136:raise ValueError('return path')
   expected=0x1234 if abi=='direct-rdx' else OUT
   if m.get(cpu.RAX,64)!=expected:raise ValueError('return register qualification')
   if m.load(OUT,8)!=8:raise ValueError('success output qualification')
   return f'O\t{m.load(m.counter,8)}',m.seen
 raise ValueError('step bound')
def model(value,count):
 # Value and the size counter are qwords (the counter cell is loaded
 # and stored 8 bytes wide), so only their low 64 bits participate:
 # a wide or negative spelling is its low qword, never a wider int.
 if type(value) is not int or type(count) is not int:raise ValueError('domain')
 value&=cpu.U64;count&=cpu.U64
 length=1 if value<251 else 3 if value<65536 else 5 if value<1<<32 else 9
 if count==cpu.U64:return f'P\t{count}'
 if count>cpu.U64-length:return f'P\t{count+1}'
 return f'O\t{count+length}'
if __name__=='__main__':
 data=TARGET.read_bytes();assert hashlib.sha256(data).hexdigest()==SHA;image=cpu.Image(data)
 for which,(_,_,width,_) in enumerate(SITES):
  for value in [0,250,251,65535,65536,(1<<width)-1]:
   for count in [0,cpu.U64-1,cpu.U64-2,cpu.U64-8,cpu.U64]:
    result,_=evaluate(image,which,value,count);assert result==model(value,count),(which,value,count,result)
 print('five node115 physical ABI paths: marker precommit and overflow projection PASS')
 for a,b,width,abi in SITES:
  va=b-13;op=data[image.file_offset(va):image.file_offset(va)+7];assert op[:3]==bytes.fromhex('488d3d');location=va+7+struct.unpack_from('<i',op,3)[0];raw,n,line,col=struct.unpack_from('<QQII',data,image.file_offset(location));ptr=image.slots.get(location,raw)
  print(json.dumps({'owner':hex(a),'end':hex(b),'abi':abi,'location':hex(location),'relative_addend':hex(ptr),'path':data[image.file_offset(ptr):image.file_offset(ptr)+n].decode(),'line':line,'column':col}))
