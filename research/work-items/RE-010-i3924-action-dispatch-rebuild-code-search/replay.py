#!/usr/bin/env python3
"""Static #115 comparison; executes only authored Rust tests. No required arguments."""
import hashlib, io, json, pathlib, subprocess, sys
import capstone
from elftools.elf.elffile import ELFFile
HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[2]
WORK=ROOT/'work/w18-code-search'
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x455c290,0x455c503
OFFSETS=[101,286,356,496,571]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args):return subprocess.check_output(args,cwd=ROOT,text=True,stderr=subprocess.STDOUT)
def get(e,a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
   return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 raise AssertionError(hex(a))
def compare(raw,source,rels,binding):
 assert len(raw)==len(source)==627
 assert rels==[{'offset':o,'type':9,'symbol':'memcmp','addend':-4} for o in OFFSETS]
 assert binding=={'slot':0x64dfb50,'type':6,'symbol':'memcmp','addend':0}
 a=bytearray(raw);b=bytearray(source)
 for offset in OFFSETS:
  assert a[offset-2:offset]==b'\xff\x15'
  assert START+offset+4+int.from_bytes(a[offset:offset+4],'little',signed=True)==binding['slot']
  assert b[offset:offset+4]==bytes(4)
  a[offset:offset+4]=bytes(4)
 assert a==b
 ins=list(md.disasm(raw,START));assert sum(i.size for i in ins)==627
 addresses={i.address for i in ins}
 for i in ins:
  if i.group(capstone.CS_GRP_JUMP):assert i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm in addresses
 assert len([i for i in ins if i.mnemonic=='call'])==5
 return ins

def main():
 assert sys.argv[1:] in ([],['--record'])
 record=bool(sys.argv[1:]);WORK.mkdir(parents=True,exist_ok=True)
 inputs=json.loads((HERE/'inputs.json').read_text(encoding="utf-8"))
 for p,h in inputs['source_inputs'].items():assert sha((ROOT/p).read_bytes())==h,p
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==PIN
 e=ELFFile(io.BytesIO(data));raw=get(e,START,END-START)
 text_section=e.get_section_by_name('.text');assert text_section['sh_flags'] & 4
 assert text_section['sh_addr']<=START<END<=text_section['sh_addr']+text_section['sh_size']
 _,fdes=eh_frame_records(data,sections(data));fs={f['start']:f for f in fdes}
 assert fs[START]['end']==END and fs[START]['lsda'] is None
 dyn=e.get_section_by_name('.rela.dyn');syms=e.get_section(dyn['sh_link'])
 r=next(r for r in dyn.iter_relocations() if r['r_offset']==0x64dfb50)
 binding={'slot':r['r_offset'],'type':r['r_info_type'],'symbol':syms.get_symbol(r['r_info_sym']).name,'addend':r['r_addend']}
 callers=[]
 for start,site in [(0x3c17590,0x3c176c9),(0x3c193d0,0x3c198ec)]:
  f=fs[start];body=get(e,start,f['end']-start)
  i=next(i for i in md.disasm(body,start) if i.address==site)
  assert i.mnemonic=='call' and i.operands[0].imm==START
  callers.append({'fde':f,'sha256':sha(body),'call':hex(site),'bytes':i.bytes.hex()})
 objects=[]
 flags=['--edition=2021','--crate-type=lib','--emit=obj','-O','-Ccodegen-units=1','--remap-path-prefix',str(ROOT)+'=/repo']
 for n in [1,2]:
  dest=WORK/f'candidate{n}.o';run(['rustc',*flags,str(HERE/'candidate.rs'),'-o',str(dest)])
  obj=ELFFile(io.BytesIO(dest.read_bytes()));sec=obj.get_section_by_name('.text.code_search');source=sec.data()
  symbol=obj.get_section_by_name('.symtab').get_symbol_by_name('code_search')[0]
  assert symbol['st_value']==0 and symbol['st_size']==len(source)==627
  reloc=obj.get_section_by_name('.rela.text.code_search');symbols=obj.get_section(reloc['sh_link'])
  rels=[{'offset':r['r_offset'],'type':r['r_info_type'],'symbol':symbols.get_symbol(r['r_info_sym']).name,'addend':r['r_addend']} for r in reloc.iter_relocations()]
  objects.append((source,rels))
 assert objects[0]==objects[1]
 source,rels=objects[0];ins=compare(raw,source,rels,binding)
 controls=0
 for target in ['original','candidate']:
  for n in range(627):
   bad=bytearray(raw if target=='original' else source);bad[n]^=1
   try:compare(bad if target=='original' else raw,bad if target=='candidate' else source,rels,binding)
   except AssertionError:controls+=1
   else:raise AssertionError(('accepted byte mutation',target,n))
 for field,value in [('slot',0x64dfb58),('type',8),('symbol','bcmp'),('addend',1)]:
  bad=dict(binding);bad[field]=value
  try:compare(raw,source,rels,bad)
  except AssertionError:controls+=1
  else:raise AssertionError(field)
 for field,value in [('offset',100),('type',2),('symbol','bcmp'),('addend',0)]:
  bad=[dict(r) for r in rels];bad[0][field]=value
  try:compare(raw,source,bad,binding)
  except AssertionError:controls+=1
  else:raise AssertionError(field)
 logs=[]
 for profile,extra in [('debug',[]),('optimized',['-O'])]:
  dest=WORK/profile
  run(['rustc','--edition=2021','--test',*extra,str(HERE/'candidate.rs'),'-o',str(dest)])
  result=run([str(dest),'--nocapture','--test-threads=1'])
  assert 'search cases=369683' in result,result
  logs.append(profile+': 369683 search cases passed')
 mutations=[('reverse','row.code.as_str().cmp(code)','code.cmp(row.code.as_str())'),('length-only','row.code.as_str().cmp(code)','row.code.len().cmp(&code.len())'),('wrong-miss','rows.binary_search_by(|row| row.code.as_str().cmp(code))','rows.binary_search_by(|row| row.code.as_str().cmp(code)).map_err(|_|0)')]
 for name,old,new in mutations:
  text=(HERE/'candidate.rs').read_text(encoding="utf-8");assert old in text
  src=WORK/(name+'.rs');src.write_text(text.replace(old,new), encoding="utf-8");dest=WORK/name
  run(['rustc','--edition=2021','--test','-O',str(src),'-o',str(dest)])
  r=subprocess.run([str(dest),'--test-threads=1'],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
  assert r.returncode!=0,name
  (WORK/(name+'.log')).write_text(r.stdout, encoding="utf-8")
 output={'target_sha256':PIN,'fde':fs[START],'target_sha256_body':sha(raw),'candidate_sha256_body':sha(source),'target_length':len(raw),'candidate_length':len(source),'raw_equal_bytes':sum(a==b for a,b in zip(raw,source)),'normalized_equal_bytes':627,'masked_bytes':20,'classification':'normalized-only','relocations':rels,'binding':binding,'callers':callers,'static_corruption_controls':controls,'rust_mutation_controls':len(mutations),'tests':logs,'compiler':run(['rustc','--version','--verbose']).strip(),'python':sys.version.split()[0],'capstone':capstone.__version__}
 artifacts={'comparison.json':json.dumps(output,indent=2,sort_keys=True)+'\n','original.tsv':''.join(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in ins),'candidate.hex':source.hex()+'\n'}
 for name,text in artifacts.items():
  if record:(HERE/name).write_text(text, encoding="utf-8")
  else:assert (HERE/name).read_text(encoding="utf-8")==text,name
 print(json.dumps(output,indent=2,sort_keys=True))
if __name__=='__main__':main()
