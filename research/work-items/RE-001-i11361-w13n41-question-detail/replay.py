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
 assert e['fdes'][hex(BASE)]['size']==549
 rs={r['name']:r for r in e['ranges']}
 assert bytes.fromhex(rs['query_literal']['hex'])==b'settledOutcome'
 rels={int(r['slot'],16):int(r['target'],16) for r in e['relocations']}
 for slot,target in [(0x64431c8,0x297e840),(0x64428d8,0x2979e70),(0x64e7070,BASE),(0x64e8be0,0x469b1d0)]:
  assert rels[slot]==target
 for r in e['relocations']:
  raw=bytes.fromhex(rs['reloc_'+r['slot'][2:]]['hex'])
  slot,info,target=struct.unpack('<QQq',raw);assert (slot,info,target)==(int(r['slot'],16),r['info'],int(r['target'],16))
 for site,target in [(0x2975ce2,0x29698d0),(0x2979edf,0x29c7e40),(0x29c7eba,0x2a3ceb0)]:
  b=at(site,5);assert b[0]==0xe8 and site+5+struct.unpack_from('<i',b,1)[0]==target
 for site,slot in [(0x2a3d236,0x64e7070),(0x2a3d3bd,0x64e7070)]:
  b=at(site,6);assert b[:2]==b'\xff\x15' and site+6+struct.unpack_from('<i',b,2)[0]==slot
 # Validate ancestry instructions from their enclosing FDE entry, not a byte scan.
 for parent,sites in [(0x29698d0,[0x29699ee,0x2969c13]),(0x297e840,[0x297e8b7,0x297e8d4]),(0x2979e70,[0x2979edf]),(0x29c7e40,[0x29c7eba]),(0x2a3ceb0,[0x2a3d21c,0x2a3d236,0x2a3d3a4,0x2a3d3bd])]:
  decoded={i.address for i in Cs(CS_ARCH_X86,CS_MODE_64).disasm(at(parent,e['fdes'][hex(parent)]['size']),parent)}
  assert all(site in decoded for site in sites)
 assert 0x600060+struct.unpack('<i',bytes.fromhex(rs['request_slot']['hex']))[0]==0x2975ca3
 return bytes.fromhex(rs['conversion']['hex'])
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
texts=[b'',b'a',b'question',b'quote"\\\n\x00','\u03bb\U0001f30a'.encode(),b'x'*4096]
numbers=[0,1,2**32-1,2**32,2**63,2**64-1]
cases=[]
for tag in (0,1):
 for n in numbers:
  for name in texts:
   for desc in texts:
    for fail in (0,1,2):cases.append((418,tag,n,fail,name,desc))
for tag in (2,3,2**32,2**64-1):
 for n in numbers:cases.append((418,tag,n,1,b'a',b'b'))
for outer in list(range(256))+[417,419,65534,65535]:
 for n in (0,255):cases.append((outer,0,n,1,b'a',b'b'))
def line(c):return ' '.join(str(v) for v in c[:4])+' '+(c[4].hex() or '-')+' '+(c[5].hex() or '-')
inputs='\n'.join(map(line,cases))+'\n'
expected=[];visited=set();calls=set()
for c in cases:
 out,vs,cs=interpret(code,*c);expected.append(out);visited|=vs;calls|=set(cs)
with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as temp:
 temp=Path(temp)
 def build(source,path):
  subprocess.run(['rustc','--edition=2021','-C','opt-level=3',str(source),'-o',str(path)],check=True)
 def run(exe):return subprocess.check_output([str(exe)],input=inputs,text=True).splitlines()
 exe=temp/'detail';build(P/'detail.rs',exe);actual=run(exe)
 assert len(actual)==len(expected)
 for i,(a,b) in enumerate(zip(actual,expected)):
  assert a==b,(i,cases[i][:4],a,b)
 print(f'PASS {len(cases)} exact modeled output comparisons including allocation failures', flush=True)
 subprocess.run(['rustc','--edition=2021','--test',str(P/'detail.rs'),'-o',str(temp/'tests')],check=True)
 subprocess.run([str(temp/'tests')],check=True)
 # Complete compiled symbol, with no masking or relocation replacement.
 with exe.open('rb') as f:
  el=ELFFile(f);sym=next(s for s in el.get_section_by_name('.symtab').iter_symbols() if s.name=='convert')
  sec=el.get_section(sym['st_shndx']);off=sym['st_value']-sec['sh_addr'];body=sec.data()[off:off+sym['st_size']]
 print('Rust convert extent',len(body),'sha256',sha(body),'target extent',len(code),'sha256',sha(code),'raw_equal',body==code, flush=True)
 source=(P/'detail.rs').read_text()
 for label,old,new in [('tag','if tag > 1','if tag > 0'),('number','Ok(Owned::Question { tag, number, name, description })','Ok(Owned::Question { tag, number: 0, name, description })'),('string','let description = clone(description)?;','let description = clone(name.as_slice())?;'),('error','Ok(Owned::Other(bytes))','Ok(Owned::Other([0;112]))')]:
  assert old in source
  src=temp/(label+'.rs');src.write_text(source.replace(old,new,1));mut=temp/label;build(src,mut)
  assert run(mut)!=expected
  print('Rust semantic mutant rejected:',label, flush=True)
for label,address,new in [('result tag',0x2f173de,0xa3),('variant',0x2f17403,2),('name length',0x2f1740d,0x28),('destination',0x2f17568,0x20)]:
 b=bytearray(code);assert b[address-BASE]!=new;b[address-BASE]=new
 rejected=False
 for c,exp in zip(cases,expected):
  try:got=interpret(bytes(b),*c)[0]
  except (AssertionError,KeyError):rejected=True;break
  if got!=exp:rejected=True;break
 assert rejected,label
 print('Instruction semantic mutant rejected (digest bypassed):',label, flush=True)
ins=list(Cs(CS_ARCH_X86,CS_MODE_64).disasm(code,BASE))
miss=[hex(i.address) for i in ins if i.address not in visited]
print('Visited instructions',len(visited),'of',len(ins),'unvisited',','.join(miss), flush=True)
print('Visited helper sites',','.join(hex(a) for a,b in sorted(calls)), flush=True)
print(subprocess.check_output(['rustc','--version'],text=True).strip(), flush=True)
print('Replay PASS; no captured code executed; lookup/allocation/memcpy are fixtures; unwind excluded', flush=True)
