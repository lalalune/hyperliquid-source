#!/usr/bin/env python3
"""MIT. Static instruction assertions for the bridge event/state pair boundary."""
import bisect, hashlib, json, struct, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM
ROOT=Path(__file__).resolve().parents[3];P=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
import elf_index, fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASES=[0x1b5d960,0x30e64f0,0x4ab8bd0]
KEYS=[0x1b18ec0,0x31e8440,0x48fc5f0]
VALUES=[0x1908840,0x3149740,0x4b1d130]
DROPS=[0x1895890,0x301db20,0x4869ef0]
COLLECTORS=[0x27e84d0,0x3784f10,0x59b35f0]
def need(ok,msg):
 if not ok:raise ValueError(msg)
class Proof:
 def __init__(self,data):
  need(hashlib.sha256(data).hexdigest()==SHA,'target digest')
  self.data=data;self.ss=elf_index.sections(data)
  _,fs=fde_extents.eh_frame_records(data,self.ss);self.fs={f['start']:f for f in fs};self.starts=sorted(self.fs)
  self.md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);self.md.detail=True
  self.mutation=None
 def read(self,a,n):
  ss=[s for s in self.ss if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size']]
  need(len(ss)==1,'mapped extent');s=ss[0];o=s['offset']+a-s['address'];v=self.data[o:o+n]
  if self.mutation and a<=self.mutation[0]<a+n:
   v=bytearray(v);v[self.mutation[0]-a]^=self.mutation[1];v=bytes(v)
  return v
 def decode(self,b):
  f=self.fs[b];raw=self.read(b,f['end']-b);ii=list(self.md.disasm(raw,b));by={i.address:i for i in ii}
  need(sum(i.size for i in ii)==len(raw),'complete FDE decode');edges=[]
  for i in ii:
   if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
    need(i.operands[0].imm in by,'CFG instruction boundary');edges.append([hex(i.address),hex(i.operands[0].imm)])
  return by,dict(start=hex(b),end=hex(f['end']),fde=hex(f['fde']),lsda=hex(f['lsda']),body_sha256=hashlib.sha256(raw).hexdigest(),instructions=len(ii),direct_edges=edges)
 def seq(self,by,a,lines):
  for want in lines:
   i=by[a];need((i.mnemonic+' '+i.op_str).strip()==want,f'instruction {a:#x}: {i.mnemonic} {i.op_str} != {want}')
   self.selected[a]=[hex(a),i.bytes.hex(),want];self.assertions+=1;a+=i.size
  return a
 def inspect(self,mutation=None):
  self.mutation=mutation;self.selected={};self.assertions=0;records=[]
  for b,k,v in zip(BASES,KEYS,VALUES):
   by,r=self.decode(b);need(self.fs[b]['end']==b+2812,'pair extent')
   for callee,length in [(k,7037),(v,4043)]:
    _,f=self.decode(callee);need(self.fs[callee]['end']==callee+length,'callee extent');records.append(f)
   q=lambda off,ls:self.seq(by,b+off,ls)
   q(0x180,['mov rbx, rdi','test ebp, ebp',f'je {b+0x9aa:#x}',
    'lea rdi, [rsp + 0xa0]','mov r14, rsi','xor edx, edx',f'call {k:#x}',
    'movzx r15d, byte ptr [rsp + 0xd8]','cmp r15b, 6',f'jne {b+0x362:#x}',
    'movups xmm0, xmmword ptr [rsp + 0xa0]','movups xmm1, xmmword ptr [rsp + 0xb0]',
    'movaps xmmword ptr [rsp + 0x1c0], xmm0','movaps xmmword ptr [rsp + 0x1d0], xmm1',f'jmp {b+0x435:#x}'])
   q(0x362,['mov rax, qword ptr [rsp + 0xd0]','mov qword ptr [rsp + 0x230], rax',
    'movups xmm0, xmmword ptr [rsp + 0xa0]','movups xmm1, xmmword ptr [rsp + 0xb0]',
    'movups xmm2, xmmword ptr [rsp + 0xc0]','movaps xmmword ptr [rsp + 0x220], xmm2',
    'mov ecx, dword ptr [rsp + 0xd9]','mov dword ptr [rsp + 8], ecx',
    'mov ecx, dword ptr [rsp + 0xdc]','mov dword ptr [rsp + 0xb], ecx',
    'movaps xmmword ptr [rsp + 0x1c0], xmm0','movaps xmmword ptr [rsp + 0x1d0], xmm1',
    'movaps xmmword ptr [rsp + 0x1e0], xmm2','mov qword ptr [rsp + 0x1f0], rax',
    'cmp ebp, 1',f'je {b+0x9df:#x}','lea rdi, [rsp + 0xa0]','mov rsi, r14','xor edx, edx',f'call {v:#x}',
    'mov rax, qword ptr [rsp + 0xa0]','movups xmm0, xmmword ptr [rsp + 0xa8]',
    'movaps xmmword ptr [rsp + 0x200], xmm0','movups xmm0, xmmword ptr [rsp + 0xb8]',
    'movaps xmmword ptr [rsp + 0x210], xmm0','cmp rax, 2',f'jne {b+0x600:#x}',
    'movaps xmm0, xmmword ptr [rsp + 0x200]','movaps xmm1, xmmword ptr [rsp + 0x210]',
    'movaps xmmword ptr [rsp + 0x2c0], xmm0','movaps xmmword ptr [rsp + 0x2d0], xmm1',
    'movaps xmmword ptr [rsp + 0x10], xmm0','movaps xmmword ptr [rsp + 0x20], xmm1',
    'movaps xmm0, xmmword ptr [rsp + 0x10]','movaps xmm1, xmmword ptr [rsp + 0x20]',
    'movaps xmmword ptr [rsp + 0x180], xmm0','movaps xmmword ptr [rsp + 0x190], xmm1',
    'movups xmmword ptr [rbx + 0x10], xmm1','movups xmmword ptr [rbx], xmm0',
    'mov qword ptr [rbx + 0x40], 2','mov rax, rbx',f'jmp {b+0x5f2:#x}'])
   q(0x5f2,['add rsp, 0x308','pop rbx','pop r14','pop r15','pop rbp','ret'])
   # Exact-size and excess-element ownership after both successful children.
   q(0x783,['cmp ebp, 2',f'jne {b+0x7f7:#x}','lea rdi, [rsp + 0x238]',
    'lea rsi, [rsp + 0xf0]','mov edx, 0x88'])
   memcpy=by[b+0x79d];need(memcpy.mnemonic=='call' and memcpy.op_str.startswith('qword ptr [rip + '),'copy slot instruction')
   slot=memcpy.address+memcpy.size+memcpy.operands[0].mem.disp
   need(slot==0x64df508,'copy slot identity');self.selected[memcpy.address]=[hex(memcpy.address),memcpy.bytes.hex(),memcpy.mnemonic+' '+memcpy.op_str]
   q(0x7a3,[f'jmp {b+0x823:#x}'])
   # Observe concrete dependency; do not assume its semantics from an FDE start.
   call=by[b+0x81e];need(call.mnemonic=='call' and call.operands[0].type==X86_OP_IMM,'cleanup direct call');drop=call.operands[0].imm
   need(drop==DROPS[BASES.index(b)],'cleanup identity')
   q(0x7f7,['mov byte ptr [rsp + 0x238], 4','mov dword ptr [rsp + 0x23c], 2',
    'mov qword ptr [rsp + 0x278], 2','lea rdi, [rsp + 0xf0]',f'call {drop:#x}'])
   q(0x823,['movzx eax, word ptr [r14 + 0x22]','cmp ax, -1',f'jne {b+0xa53:#x}'])
   q(0xa53,['inc eax','mov word ptr [r14 + 0x22], ax','lea rsi, [rsp + 0x238]','mov edx, 0x88',
    'mov rdi, rbx'])
   r.update(key=hex(k),value=hex(v),key_call=hex(b+0x198),value_call=hex(b+0x3de),excess_cleanup=hex(drop),copy_slot=hex(slot));records.append(r)
  for ix,(c,b) in enumerate(zip(COLLECTORS,BASES)):
   by,r=self.decode(c);need(self.fs[c]['end']==c+(995 if ix==2 else 999),'collector extent')
   self.seq(by,c+0xb8,['lea rdi, [rsp + 0x168]','mov rsi, r15','xor edx, edx',f'call {b:#x}',
    'mov rax, qword ptr [rsp + 0x1a8]','cmp rax, 2',f'je {c+(0x2f1 if ix==2 else 0x2f5):#x}'])
   records.append(r)
  for record in records:
   edges=record['direct_edges'];record['direct_edge_count']=len(edges)
   record['direct_edges_sha256']=hashlib.sha256(json.dumps(edges,separators=(',',':')).encode()).hexdigest()
   if int(record['start'],16) not in BASES:del record['direct_edges']
  return dict(target_sha256=SHA,functions=records,instruction_assertions=self.assertions), '\n'.join('\t'.join(self.selected[a]) for a in sorted(self.selected) if BASES[0]<=a<BASES[0]+2812)+'\n'
 def incoming(self,targets,count):
  self.mutation=None;found=[];rejected=[]
  for s in self.ss:
   if s['type']==8 or not s['flags']&4:continue
   raw=self.read(s['address'],s['size']);pos=-1
   while True:
    pos=raw.find(b'\xe8',pos+1)
    if pos<0 or pos+5>len(raw):break
    a=s['address']+pos;t=a+5+struct.unpack_from('<i',raw,pos+1)[0]
    if t not in targets:continue
    ix=bisect.bisect_right(self.starts,a)-1;f=self.fs[self.starts[ix]] if ix>=0 else None
    if f is None or a>=f['end']:rejected.append(hex(a));continue
    by,r=self.decode(f['start'])
    if a not in by or by[a].mnemonic!='call':rejected.append(hex(a));continue
    found.append([hex(f['start']),hex(a),hex(t)])
  need(len(found)==count and not rejected,'incoming census');return found

def main():
 for name,digest in json.loads((P/'inputs.json').read_text(encoding="utf-8")).items():
  need(hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==digest,'input digest '+name)
 p=Proof((ROOT/'artifacts/node/115/hl-node').read_bytes());result,raw=p.inspect();result['incoming_key_calls']=p.incoming(KEYS,15);result['incoming_pair_calls']=p.incoming(BASES,3)
 controls=[]
 for b in BASES:
  for off in [0x190,0x199,0x1a3,0x1a9,0x1aa,0x3ca,0x3df,0x40e,0x410,0x45c,0x464,0x785,0x786,0x7ff,0x807,0x812,0x81f,0xa58]:
   try:p.inspect((b+off,1))
   except (ValueError,KeyError) as e:controls.append(dict(va=hex(b+off),rejection=str(e)))
   else:raise AssertionError(f'accepted mutation {b+off:#x}')
 for c in COLLECTORS:
  for off in [0xc6,0xd0,0xd5]:
   try:p.inspect((c+off,1))
   except (ValueError,KeyError) as e:controls.append(dict(va=hex(c+off),rejection=str(e)))
   else:raise AssertionError(f'accepted collector mutation {c+off:#x}')
 for b in BASES+KEYS+VALUES+COLLECTORS:need(b+1 not in p.fs,'nonentry control')
 try:Proof(b'wrong target')
 except ValueError as e:need(str(e)=='target digest','digest rejection')
 else:raise AssertionError('digest accepted')
 result['mutation_controls']=controls;result['nonentry_controls']=12;result['digest_controls']=1
 if '--record' in sys.argv:
  (P/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(P/'selected.tsv').write_text(raw, encoding="utf-8")
 else:
  need(result==json.loads((P/'observations.json').read_text(encoding="utf-8")),'record replay');need(raw==(P/'selected.tsv').read_text(encoding="utf-8"),'selected bytes replay')
 print(json.dumps(dict(result='PASS',functions=12,incoming_key_calls=15,incoming_pair_calls=3,selected_pairs=3,instruction_assertions=result['instruction_assertions'],mutation_controls=len(controls),nonentry_controls=12,digest_controls=1)))
if __name__=='__main__':main()
