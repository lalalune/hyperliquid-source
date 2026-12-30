#!/usr/bin/env python3
"""MIT. Static #115 cross-component proof; no target execution."""
import bisect, hashlib, io, json, struct, sys, platform
from pathlib import Path
import capstone, numpy as np
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
P=Path(__file__).parent
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RANGES=[(0x4472bad,0x4472bd5),(0x44789e1,0x4478a83),(0x44792e5,0x4479325),(0x447937c,0x44793b2),(0x44793c1,0x44793f7)]
def inspect(data,census=True):
 e=ELFFile(io.BytesIO(data));ss=list(e.iter_sections())
 def off(a,n=1):
  s=next(s for s in ss if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
  return s['sh_offset']+a-s['sh_addr']
 def read(a,n):return data[off(a,n):off(a,n)+n]
 rel={r['r_offset']:(r['r_info_type'],r['r_addend']) for s in ss if s['sh_type']=='SHT_RELA' for r in s.iter_relocations()}
 for a,t in [(0x64eaab0,0x44789d0),(0x64e0918,0x64f06c0),(0x64f06c0,0x17785f0),(0x64df9f0,0x5c87d50)]:assert rel[a]==(8,t)
 _,fs,_=fde_extents(data);by={f['start']:f for f in fs};md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 ins={};bodies=[]
 for a,b in [(0x4472ba0,0x4472e96),(0x44789d0,0x447946b)]:
  f=by[a];assert f['end']==b
  raw=read(a,b-a);ii=list(md.disasm(raw,a));assert sum(i.size for i in ii)==len(raw)
  ins.update({i.address:i for i in ii})
  bodies.append(dict(start=hex(a),end=hex(b),file_offset=hex(off(a)),fde=hex(f['fde']),lsda=hex(f['lsda']),sha256=hashlib.sha256(raw).hexdigest()))
 def exact(a,m,o):assert (ins[a].mnemonic,ins[a].op_str)==(m,o),(hex(a),ins[a].op_str)
 for a,m,o in [
 (0x4472bb2,'mov','r15, rdi'),(0x4472bba,'lea','rdi, [rsp + 8]'),(0x4472bbf,'mov','rsi, r15'),
 (0x4472bc8,'mov','rbx, qword ptr [rsp + 8]'),(0x44789e1,'mov','r14, rsi'),
 (0x4478a15,'cmp','byte ptr [r14 + 0x140], 0'),(0x4478a1d,'je','0x4478aee'),
 (0x4478a2a,'mov','eax, dword ptr [rbx + 0x50]'),(0x4478a2f,'jne','0x447937c'),
 (0x4478a35,'movzx','eax, byte ptr [rbx + 0x48]'),(0x4478a39,'lea','ecx, [rax - 0x13]'),
 (0x4478a3c,'cmp','ecx, 8'),(0x4478a3f,'jae','0x44792e5'),
 (0x44792e5,'cmp','eax, 0xa'),(0x44792e8,'je','0x4478a45'),
 (0x44792ee,'cmp','eax, 0x20'),(0x44792f1,'je','0x4478a45'),
 (0x44792f7,'mov','eax, dword ptr [rbx + 0x50]'),(0x44792fc,'jne','0x44793c1'),
 (0x4479302,'movzx','eax, byte ptr [rbx + 0x48]'),(0x4479306,'cmp','eax, 0x1f'),
 (0x4479309,'ja','0x4479319'),(0x447930b,'mov','ecx, 0x8000c000'),
 (0x4479310,'bt','ecx, eax'),(0x4479313,'jb','0x4478a45'),(0x4479320,'jmp','0x4478a45'),
 (0x44793ad,'jmp','0x4478a35'),(0x44793f2,'jmp','0x4479302'),
 (0x447938b,'lea','rdi, [rbx + 0x50]'),(0x44793d0,'lea','rdi, [rbx + 0x50]'),
 (0x44793a2,'mov','esi, 1'),(0x44793e7,'mov','esi, 1'),
 (0x4478a45,'movups','xmm0, xmmword ptr [r14 + 0x68]'),
 (0x4478a4a,'mov','qword ptr [rsp + 0x18], 0'),(0x4478a53,'mov','qword ptr [rsp + 0x20], 8'),
 (0x4478a5c,'mov','qword ptr [rsp + 0x28], 0'),(0x4478a7e,'call','0x3d9c150')]:exact(a,m,o)
 refs=[]
 for a,t in [(0x4472bc2,0x64eaab0),(0x4478a23,0x64e0918),(0x4479319,0x64ffe80),
 (0x447938f,0x6411220),(0x4479396,0x6411248),(0x44793a7,0x64df9f0),
 (0x44793d4,0x6411220),(0x44793db,0x6411248),(0x44793ec,0x64df9f0)]:
  i=ins[a];assert [i.address+i.size+o.mem.disp for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP]==[t]
  refs.append([hex(a),hex(t)])
 assert next(s for s in ss if s['sh_addr']<=0x64ffe80<s['sh_addr']+s['sh_size'])['sh_type']=='SHT_NOBITS'
 # The loaded EAX and flag bits are dead before the first call in the join block.
 live={'eax','rax','ax','al','eflags'}
 for i in md.disasm(read(0x4478a45,0x39),0x4478a45):
  reads,writes=i.regs_access()
  assert not any(md.reg_name(r) in live for r in reads),(hex(i.address),reads)
  if any(md.reg_name(r) in ('rax','eax') for r in writes):live-={'eax','rax','ax','al'}
  if any(md.reg_name(r)=='eflags' for r in writes):live.discard('eflags')
 # 8-byte LEA writes RAX before the call; no flag-dependent branch before it.
 assert ins[0x4478a6a].mnemonic=='lea' and ins[0x4478a6a].op_str=='rax, [rsp + 0x17]'
 names={}
 for tag in [10,14,15,*range(19,27),31,32]:
  slot=0x6410ce8+16*tag;kind,p=rel[slot];assert kind==8
  names[str(tag)]=read(p,struct.unpack('<Q',read(slot+8,8))[0]).decode()
 assert names=={'10':'Ea2','14':'HeavyTestnet','15':'HeavyMainnet','19':'SoloTestnet','20':'SoloMainnet','21':'LockerTestnet','22':'LockerMainnet','23':'RpcTestnet','24':'RpcSandbox','25':'RpcMainnet','26':'RpcMainnet2','31':'WebSandbox','32':'SoloSandbox'}
 direct=[];got=[]
 if census:
  text=e.get_section_by_name('.text');buf=text.data();base=text['sh_addr'];starts=[f['start'] for f in fs]
  def owner_instruction(a):
   f=fs[bisect.bisect_right(starts,a)-1]
   if a>=f['end']:return []
   return [(f,i) for i in md.disasm(read(f['start'],f['end']-f['start']),f['start']) if i.address<=a<i.address+i.size]
  for op in (b'\xe8',b'\xe9'):
   p=-1
   while True:
    p=buf.find(op,p+1)
    if p<0 or p+5>len(buf):break
    a=base+p
    if a+5+struct.unpack_from('<i',buf,p+1)[0]==0x44789d0:
     for f,i in owner_instruction(a):
      if i.address==a and i.mnemonic in ('call','jmp'):direct.append(hex(a))
  for shift in range(4):
   n=(len(buf)-shift)//4;vals=np.frombuffer(buf[shift:shift+n*4],dtype='<i4').astype(np.int64);pos=np.arange(n,dtype=np.int64)*4+shift
   for p in pos[vals+pos+base+4==0x64eaab0]:
    for f,i in owner_instruction(base+int(p)):
     if any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP and i.address+i.size+o.mem.disp==0x64eaab0 for o in i.operands):got.append([hex(f['start']),hex(i.address),i.mnemonic])
  assert direct==[] and got==[['0x4472ba0','0x4472bc2','call']]
 assert [hex(a) for a,r in rel.items() if r==(8,0x44789d0)]==['0x64eaab0']
 raw=[dict(va=hex(i.address),bytes=i.bytes.hex(),op=i.mnemonic+' '+i.op_str) for i in ins.values() if any(a<=i.address<b for a,b in RANGES)]
 return dict(target=DIGEST,functions=bodies,refs=refs,names=names,direct_callers=direct,got_callers=got,instructions=raw)
def main():
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert hashlib.sha256(data).hexdigest()==DIGEST
 out=inspect(data);e=ELFFile(io.BytesIO(data));ss=list(e.iter_sections())
 controls=[]
 for name,a in [('caller-slot',0x4472bc2+2),('config-slot',0x4478a23+3),('input-arm',0x4478a1d+2),('first-range',0x4478a3c+2),('special-ten',0x44792e5+2),('special-32',0x44792ee+2),('second-bound',0x4479306+2),('bit-mask',0x447930b+1),('flag-address',0x4479319+3),('join',0x4479320+1),('slow-rejoin',0x44793f2+1),('collection-call',0x4478a7e+1)]:
  s=next(s for s in ss if s['sh_addr']<=a<s['sh_addr']+s['sh_size']);o=s['sh_offset']+a-s['sh_addr'];bad=bytearray(data);bad[o]^=1
  try:inspect(bytes(bad),False)
  except (AssertionError,KeyError):controls.append(name)
  else:raise AssertionError('accepted mutation '+name)
 # Independent truth table, allowing different tag values on the two reads.
 cases=0
 for first in range(256):
  for second in range(256):
   machine=not (((first-19)&0xffffffff)<8 or first==10 or first==32) and (second>31 or not ((0x8000c000>>(second&31))&1))
   model=first not in {10,19,20,21,22,23,24,25,26,32} and second not in {14,15,31}
   assert machine==model;cases+=1
 out.update(rejected_mutations=controls,tag_pair_cases=cases)
 rendered=json.dumps(out,indent=2,sort_keys=True)+'\n'
 if '--write' in sys.argv:(P/'observations.json').write_text(rendered, encoding="utf-8")
 else:assert rendered==(P/'observations.json').read_text(encoding="utf-8")
 print('Python',platform.python_version(),'Capstone',capstone.__version__,'numpy',np.__version__)
 print('PASS: 2 FDEs; 1 GOT caller; no direct callers; dead flag read; 65536 tag pairs; 12 rejected mutations; static only')
if __name__=='__main__':main()
