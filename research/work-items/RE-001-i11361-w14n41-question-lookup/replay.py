#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import copy,hashlib,json,struct,subprocess,tempfile,sys
sys.dont_write_bytecode=True
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from model import interpret,BASE
P=Path(__file__).resolve().parent
ROOT=next(p for p in P.parents if (p/'artifacts/node/115/hl-node').is_file())
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha=lambda b:hashlib.sha256(b).hexdigest()
with (ROOT/'artifacts/node/115/hl-node').open('rb') as f:
 assert sha(f.read())==SHA
 f.seek(0);elf=ELFFile(f)
 sections=[(s['sh_addr'],s.data()) for s in elf.iter_sections() if s['sh_type']!='SHT_NOBITS']
def at(a,n):
 for b,d in sections:
  if b<=a and a+n<=b+len(d):return d[a-b:a-b+n]
 raise AssertionError(hex(a))
def verify(e):
 assert e['target_sha256']==SHA
 for r in e['ranges']:
  data=at(int(r['va'],16),r['size']);assert data.hex()==r['hex'] and sha(data)==r['sha256']
 for a,r in e['fdes'].items():
  a=int(a,16);v=int(r['fde_va'],16);data=at(v,16)
  assert data.hex()==r['fde_prefix_hex']
  assert v+8+struct.unpack_from('<i',data,8)[0]==a
  assert struct.unpack_from('<I',data,12)[0]==r['size']
  h=int(r['header_va'],16);assert at(h,8).hex()==r['header_hex']
 assert e['fdes'][hex(BASE)]['size']==734
 rs={r['name']:r for r in e['ranges']}
 assert bytes.fromhex(rs['query_literal']['hex'])==b'settledOutcome'
 rels={int(r['slot'],16):int(r['target'],16) for r in e['relocations']}
 for slot,target in [(0x64431c8,0x297e840),(0x64428d8,0x2979e70),(0x64e7070,0x2f173b0),(0x64e8be0,BASE)]:
  assert rels[slot]==target
 for r in e['relocations']:
  raw=bytes.fromhex(rs['reloc_'+r['slot'][2:]]['hex'])
  slot,info,target=struct.unpack('<QQq',raw);assert (slot,info,target)==(int(r['slot'],16),r['info'],int(r['target'],16))
 for site,target in [(0x2975ce2,0x29698d0),(0x2979edf,0x29c7e40),(0x29c7eba,0x2a3ceb0)]:
  b=at(site,5);assert b[0]==0xe8 and site+5+struct.unpack_from('<i',b,1)[0]==target
 for site,slot in [(0x2a3d236,0x64e7070),(0x2a3d3bd,0x64e7070),(0x2f173d2,0x64e8be0)]:
  b=at(site,6);assert b[:2]==b'\xff\x15' and site+6+struct.unpack_from('<i',b,2)[0]==slot
 # Validate ancestry instructions from their enclosing FDE entry, not a byte scan.
 for parent,sites in [(0x29698d0,[0x29699ee,0x2969c13]),(0x297e840,[0x297e8b7,0x297e8d4]),(0x2979e70,[0x2979edf]),(0x29c7e40,[0x29c7eba]),(0x2a3ceb0,[0x2a3d21c,0x2a3d236,0x2a3d3a4,0x2a3d3bd])]:
  decoded={i.address for i in Cs(CS_ARCH_X86,CS_MODE_64).disasm(at(parent,e['fdes'][hex(parent)]['size']),parent)}
  assert all(site in decoded for site in sites)
 assert 0x600060+struct.unpack('<i',bytes.fromhex(rs['request_slot']['hex']))[0]==0x2975ca3
 assert bytes.fromhex(rs['conversion']['hex'])[34:36]==b'\xff\x15'
 return bytes.fromhex(rs['lookup']['hex'])
e=json.loads((P/'evidence.json').read_text());code=verify(e)
print('Artifact, focused bytes, FDEs, relative relocations and ownership calls PASS', flush=True)
for label,mutate in [
 ('digest',lambda x:x.update(target_sha256='0'*64)),
 ('body',lambda x:x['ranges'][0].update(hex='00'+x['ranges'][0]['hex'][2:])),
 ('extent',lambda x:x['fdes'][hex(BASE)].update(size=548)),
 ('relocation',lambda x:x['relocations'][0].update(target='0x1'))]:
 x=copy.deepcopy(e);mutate(x)
 try:verify(x)
 except AssertionError:print('Evidence corruption rejected:',label, flush=True)
 else:raise AssertionError(label)
# Synthetic inputs: key, limit, primary len/key/pointer, secondary len/key/pointer,
# then two primary lookup (tag,index) pairs and one secondary pair.
cases=[]
from itertools import product
numbers=[0,1,2**32-1,2**32,2**63,2**64-2,2**64-1]
for key,limit,n,m,pk,qk in product(numbers,numbers,[0,1],[0,1],[False,True],[False,True]):
 cases.append((key,limit,n,key if pk else key^1,1,m,key if qk else key^1,1,0,0,0,0,0,0))
# Primary multi-entry lookup; noncanonical tags are machine controls only.
for key,limit,t1,t2,index,ptr in product([0,2**64-1],[0,1,2**64-1],[0,1,2,3,2**64-1],[0,1,2,3,2**64-1],[0,1,2,3,2**64-1],[0,1]):
 cases.append((key,limit,3,0,ptr,0,0,1,t1,0,t2,index,0,0))
for key,limit,tag,index,ptr,n,t1,t2 in product([0,1,2**64-2],[1,2,2**64-1],[0,1,2,3,2**64-1],[0,1,2,3,2**64-1],[0,1],[0,3],[0,2],[0,2]):
 cases.append((key,limit,n,0,1,3,0,ptr,t1,0,t2,0,tag,index))
# Large index/stride and unsigned length boundaries, no backing memory dereference.
for count,index in product([2**32,2**63,2**64-1],[0,2**32-1,2**63,2**64-2,2**64-1]):
 cases.append((1,2,count,0,1,0,0,1,1,0,1,index,0,0))
 cases.append((1,2,0,0,1,count,0,1,0,0,0,0,1,index))
cases=list(dict.fromkeys(cases))
inputs='\n'.join(' '.join(map(str,c)) for c in cases)+'\n'
expected=[];visited=set();calls=set()
for c in cases:
 out,vs,cs=interpret(code,*c);expected.append(out);visited|=vs;calls|=set(cs)
with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as temp:
 temp=Path(temp)
 def build(source,path):
  subprocess.run(['rustc','--edition=2021','-C','opt-level=3',str(source),'-o',str(path)],check=True)
 def run(exe):return subprocess.check_output([str(exe)],input=inputs,text=True).splitlines()
 exe=temp/'lookup';build(P/'lookup.rs',exe);actual=run(exe)
 assert len(actual)==len(expected)
 for i,(a,b) in enumerate(zip(actual,expected)):
  assert a==b,(i,cases[i],a,b)
 print(f'PASS {len(cases)} exact modeled output/drop-count comparisons including bounds failures', flush=True)
 subprocess.run(['rustc','--edition=2021','--test',str(P/'lookup.rs'),'-o',str(temp/'tests')],check=True)
 subprocess.run([str(temp/'tests')],check=True)
 with exe.open('rb') as f:
  el=ELFFile(f);sym=next(s for s in el.get_section_by_name('.symtab').iter_symbols() if s.name=='convert')
  sec=el.get_section(sym['st_shndx']);off=sym['st_value']-sec['sh_addr'];body=sec.data()[off:off+sym['st_size']]
 print('Rust convert extent',len(body),'sha256',sha(body),'target extent',len(code),'sha256',sha(code),'raw_equal',body==code, flush=True)
 source=(P/'lookup.rs').read_text()
 for label,old,new in [('limit','key>=limit','key>limit'),('stride','index.wrapping_mul(120)','index.wrapping_mul(96)'),('tag','tag&1==0','tag!=1'),('index','index>=primary.len','index>primary.len'),('error','Error(255,Some(key))','Error(253,Some(key))')]:
  assert old in source
  src=temp/(label+'.rs');src.write_text(source.replace(old,new,1));mut=temp/label;build(src,mut)
  assert run(mut)!=expected
  print('Rust semantic mutant rejected:',label, flush=True)
# Instruction mutations run only through the interpreter, never as machine code.
for label,address,new in [('primary stride',0x469b2d3,0x60),('range branch',0x469b319,0x77),('absent tag',0x469b43e,3),('result tag',0x469b446,2)]:
 b=bytearray(code);assert b[address-BASE]!=new;b[address-BASE]=new
 rejected=False
 for c,exp in zip(cases,expected):
  try:got=interpret(bytes(b),*c)[0]
  except (AssertionError,KeyError):rejected=True;break
  if got!=exp:rejected=True;break
 assert rejected,label
 print('Instruction semantic mutant rejected (integrity bypass only for this negative control):',label, flush=True)
ins=list(Cs(CS_ARCH_X86,CS_MODE_64).disasm(code,BASE))
miss=[hex(i.address) for i in ins if i.address not in visited]
print('Visited instructions',len(visited),'of',len(ins),'unvisited',','.join(miss), flush=True)
print('Visited helper sites',','.join(hex(a) for a,b in sorted(calls)), flush=True)
print(subprocess.check_output(['rustc','--version'],text=True).strip(), flush=True)
print('Replay PASS; no captured code executed; map helpers/drop are fixtures; unwind excluded', flush=True)
