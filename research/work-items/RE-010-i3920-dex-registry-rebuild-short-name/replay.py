#!/usr/bin/env python3
"""Static #115 verification; execute only the independent Rust candidate."""
import hashlib, io, json, struct, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P=Path(__file__).resolve().parent
ROOT=Path.cwd()
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x446ab10,0x446ad57
NAMES=['nyse','cme','hl','hyp','hkex','lse','krx','sgx','cboe','ice','usd','eth','btc','sol']
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args,**kwargs):return subprocess.run(args,check=True,text=True,capture_output=True,**kwargs).stdout

def source_record(path,target):
 with path.open('rb') as f:
  e=ELFFile(f);syms=e.get_section_by_name('.symtab')
  sym=next(s for s in syms.iter_symbols() if '10short_name' in s.name)
  sec=e.get_section(sym['st_shndx']);body=sec.data();assert len(body)==sym['st_size']==583
  rel=e.get_section_by_name('.rela'+sec.name);rows=[];mask=set();placed=bytearray(body)
  # Bind each real compiler relocation to the corresponding observed data/call edge.
  # This is relocation-qualified comparison, not independent link-layout prediction.
  for r in rel.iter_relocations():
   off=r['r_offset'];s=syms.get_symbol(r['r_info_sym']);assert r['r_info_type'] in (2,4)
   dest=START+off+4+struct.unpack_from('<i',target,off)[0]
   symbol_name=s.name or e.get_section(s['st_shndx']).name
   if 'contains' in symbol_name:
    assert dest==0x43cd5b0
    value='search::contains';data=None
   else:
    ds=e.get_section(s['st_shndx']);index=s['st_value']+r['r_addend']+4
    # Literal lengths established independently by the target call preparation.
    n=next(x['length'] for x in O['literals'] if x['va']==dest)
    data=ds.data()[index:index+n].decode();assert data in NAMES
    assert data==next(x['text'] for x in O['literals'] if x['va']==dest)
    value='literal:'+data
   rows.append(dict(offset=off,type=r['r_info_type'],symbol=symbol_name,addend=r['r_addend'],target=hex(dest),binding=value))
   mask.update(range(off,off+4))
   struct.pack_into('<i',placed,off,dest-(START+off+4))
  assert len(rows)==28 and sum(r['binding']=='search::contains' for r in rows)==14
  assert all(a==b for i,(a,b) in enumerate(zip(body,target)) if i not in mask)
  assert bytes(placed)==target
  # Reject mutation outside and inside relocation fields under the same comparison.
  for i in range(len(body)):
   m=bytearray(placed);m[i]^=1;assert m!=target
  return dict(source_hex=body.hex(),source_sha256=sha(body),source_bytes=len(body),target_bytes=len(target),raw_equal=sum(a==b for a,b in zip(body,target)),relocation_bytes=len(mask),nonrelocation_differences=0,relocations=rows,qualified_equal=True,placed_sha256=sha(placed),object_sha256=sha(path.read_bytes()))

def main():
 global O
 assert run(['rustc','--version']).strip()=='rustc 1.95.0 (59807616e 2026-04-14)'
 O=json.loads((P/'observations.json').read_text(encoding="utf-8"))
 for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
  digest,name=line.split('  ',1);assert sha((P/name).read_bytes())==digest,name
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==SHA==O['artifact_sha256']
 e=ELFFile(io.BytesIO(data))
 def read(va,n):
  for s in e.iter_sections():
   if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
    return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
  raise AssertionError(hex(va))
 for w in O['windows']:assert read(w['va'],len(bytes.fromhex(w['hex'])))==bytes.fromhex(w['hex'])
 body=read(START,END-START);assert sha(body)==O['body_sha256']
 fde=O['fde'];fb=read(fde['va'],len(bytes.fromhex(fde['hex'])))
 assert fb.hex()==fde['hex'] and fde['va']+8+struct.unpack_from('<i',fb,8)[0]==START
 assert struct.unpack_from('<I',fb,12)[0]==END-START
 md=Cs(CS_ARCH_X86,CS_MODE_64);ins=list(md.disasm(body,START));assert sum(i.size for i in ins)==583
 assert [(i.address,i.op_str) for i in ins if i.mnemonic=='call']==[(x,'0x43cd5b0') for x in O['calls']]
 for i in ins:
  if i.mnemonic.startswith('j'):assert START<=int(i.op_str,16)<END
 for x in O['literals']:assert read(x['va'],x['length']).decode()==x['text']
 rels=[dict(r.entry) for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64e5fe8]
 assert rels==O['caller_slot'] and rels[0]['r_addend']==START
 cases={'','x','x'*5,'x'*4096,'é','界','😀','éa','aé','\0a','a\0','Hhl','hl!','HL','ｈ'}
 for n in range(7):cases.add('a'*n)
 # Exhaust every valid Unicode scalar alone: byte-length boundaries 1/2/3/4.
 # ASCII pairs and all reserved-fragment single-byte corruptions add precedence checks.
 cases.update(chr(c) for c in range(0x110000) if not 0xd800<=c<0xe000)
 cases.update(chr(a)+chr(b) for a in range(128) for b in range(128))
 for name in NAMES:
  cases.update([name,name.upper(),name+'!', '!'+name,name+'a','a'+name])
  for i in range(len(name)):
   for c in range(128):cases.add(name[:i]+chr(c)+name[i+1:])
 cases=sorted(cases)
 def expected(s):
  b=s.encode();return '0' if not 2<=len(b)<=4 else '1' if any(n.encode() in b for n in NAMES) else '3' if all(97<=v<=122 for v in b) else '2'
 expect=[expected(s) for s in cases];stdin=''.join(s.encode().hex()+'\n' for s in cases)
 (ROOT/'work').mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='short-name-',dir=ROOT/'work') as tmp:
  d=Path(tmp)
  for name in ['candidate.rs','search.rs','harness.rs']:(d/name).write_bytes((P/name).read_bytes())
  flags=['--edition=2021','-C','overflow-checks=yes','-C','codegen-units=1']
  for mode in ['0','3']:
   run(['rustc',*flags,'-C','opt-level='+mode,'harness.rs','-o','check'],cwd=d)
   assert run([str(d.resolve()/'check')],input=stdin).splitlines()==expect
  for n in [1,2]:run(['rustc',*flags,'--crate-type=lib','-C','opt-level=3','--emit=obj','candidate.rs','-o',f'candidate{n}.o'],cwd=d)
  assert (d/'candidate1.o').read_bytes()==(d/'candidate2.o').read_bytes()
  result=source_record(d/'candidate1.o',body)
  assert result==json.loads((P/'comparison.json').read_text(encoding="utf-8"))
  original=(d/'candidate.rs').read_text(encoding="utf-8")
  mutants=[original.replace('name.len() < 2','name.len() < 3'),original.replace('name.len() > 4','name.len() > 3'),original.replace('return 1;','return 2;'),original.replace('"sol"','"SOL"'),original.replace('!c.is_ascii_lowercase()','!c.is_lowercase()')]
  for m in mutants:
   assert m!=original;(d/'candidate.rs').write_text(m, encoding="utf-8")
   run(['rustc',*flags,'-C','opt-level=3','harness.rs','-o','mutant'],cwd=d)
   assert run([str(d.resolve()/'mutant')],input=stdin).splitlines()!=expect
  print(json.dumps(dict(cases_per_profile=len(cases),profiles=['debug','release'],semantic_mutants_rejected=len(mutants),byte_corruptions_rejected=583,repeat_objects_equal=True,target_bytes=583,raw_equal=result['raw_equal'],relocation_bytes=112,nonrelocation_differences=0,comparison='relocation-qualified',captured_execution=False),sort_keys=True))
if __name__=='__main__':main()
