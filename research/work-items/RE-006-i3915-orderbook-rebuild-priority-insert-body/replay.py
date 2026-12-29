#!/usr/bin/env python3
# MIT. Offline compiler comparison; never executes captured instructions.
import hashlib, io, json, pathlib, subprocess, tempfile
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P=pathlib.Path(__file__).resolve().parent
H=lambda b:hashlib.sha256(b).hexdigest()
def run(args):
 r=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
 if r.returncode: raise RuntimeError(r.stdout)
 return r.stdout

def extract(directory):
 for obj in sorted(directory.glob('*.o')):
  e=ELFFile(io.BytesIO(obj.read_bytes())); symtab=e.get_section_by_name('.symtab')
  for s in symtab.iter_symbols():
   if s.name!='priority_insert' or not s['st_size']:continue
   sec=e.get_section(s['st_shndx']);start=s['st_value'];size=s['st_size'];body=sec.data()[start:start+size];rels=[]
   for rs in e.iter_sections():
    if not isinstance(rs,RelocationSection) or rs['sh_info']!=s['st_shndx']:continue
    table=e.get_section(rs['sh_link'])
    for r in rs.iter_relocations():
     if start<=r['r_offset']<start+size:
      sy=table.get_symbol(r['r_info_sym']);name=sy.name
      if not name and isinstance(sy['st_shndx'],int):name=e.get_section(sy['st_shndx']).name
      rels.append({'offset':r['r_offset']-start,'type':r['r_info_type'],'symbol':name,'addend':r['r_addend']})
   return body,rels
 raise AssertionError('missing compiler symbol')

def static(body, record):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;a=int(record['start'],16)
 ins=list(md.disasm(body,a));assert sum(i.size for i in ins)==len(body);assert len(ins)==record['instructions']
 starts={i.address for i in ins}
 for i in ins:
  if i.mnemonic.startswith('j') and i.operands[0].type==2:assert i.operands[0].imm in starts
 for offset,expected in WITNESSES.items():assert body[offset:offset+len(bytes.fromhex(expected))]==bytes.fromhex(expected)
 for c in record['calls']:
  offset=int(c['site'],16)-a; raw=bytes.fromhex(c['instruction']);assert body[offset:offset+len(raw)]==raw
 return ins
# Original instruction witnesses, full-digest validation is separate.
WITNESSES={0x3d:'4883f820',0x41:'0f92c2',0x1af:'4883fe40',0x1b3:'400f93c7',0x2c7:'488b4310',0x2d0:'4839c8',0x2d3:'480f43d1',0x2ea:'488b442408',0x2ef:'488b16',0x2f2:'488906',0x3a2:'41396908',0x3a8:'4d3b39'}
def main():
 for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
  digest,name=line.split('  ',1);assert H((P/name).read_bytes())==digest,name
 record=json.loads((P/'target.json').read_text(encoding="utf-8"));body=bytes.fromhex((P/'target.hex').read_text(encoding="utf-8"));assert H(body)==record['sha256'];static(body,record)
 target=pathlib.Path('artifacts/node/115/hl-node')
 if target.exists():
  raw=target.read_bytes();assert H(raw)==record['artifact_sha256'];e=ELFFile(io.BytesIO(raw));sec=e.get_section_by_name('.text');off=int(record['start'],16)-sec['sh_addr'];assert sec.data()[off:off+len(body)]==body
  for helper in json.loads((P/'helpers.json').read_text(encoding="utf-8")):
   off=int(helper['start'],16)-sec['sh_addr'];assert H(sec.data()[off:off+helper['length']])==helper['sha256']
 for offset in WITNESSES:
  corrupted=bytearray(body);corrupted[offset]^=1
  try:static(bytes(corrupted),record)
  except AssertionError:pass
  else:raise AssertionError('static corruption accepted')
 pathlib.Path('work').mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='priority-insert-', dir='work') as tmp:
  root=pathlib.Path(tmp);builds=[]
  for n in range(2):
   out=root/str(n);out.mkdir()
   run(['rustc','--edition=2024','--crate-name=priority_probe','--crate-type=lib','-C','opt-level=3','-C','codegen-units=16','-C','overflow-checks=yes','--remap-path-prefix',str(P)+'=/packet','--emit=obj','--out-dir',str(out),str(P/'candidate.rs')]);builds.append(extract(out))
  assert builds[0]==builds[1];candidate,rels=builds[0]
  helper_results=[]
  for h in json.loads((P/'helpers.json').read_text(encoding="utf-8")):
   found=[]
   for obj in sorted((root/'0').glob('*.o')):
    e=ELFFile(io.BytesIO(obj.read_bytes()))
    for sym in e.get_section_by_name('.symtab').iter_symbols():
     if h['candidate_symbol_fragment'] in sym.name and sym['st_size']:
      b=e.get_section(sym['st_shndx']).data()[sym['st_value']:sym['st_value']+sym['st_size']]
      found.append({'length':len(b),'sha256':H(b),'raw_equal':len(b)==h['length'] and H(b)==h['sha256']})
   assert found,h
   helper_results.append({'target':h['start'],'target_length':h['length'],'candidates':found})
  print('HELPER_COMPARISON '+json.dumps(helper_results,sort_keys=True))

  expected=json.loads((P/'comparison.json').read_text(encoding="utf-8"))
  result={'target_length':len(body),'candidate_length':len(candidate),'target_sha256':H(body),'candidate_sha256':H(candidate),'raw_equal':candidate==body,'comparison_mode':'extent-mismatch' if len(body)!=len(candidate) else 'aligned','relocations':rels,'mask':[],'two_builds_equal':True}
  assert result==expected,(result,expected)
  assert candidate==bytes.fromhex((P/'candidate.hex').read_text(encoding="utf-8"))
  for opt in ['0','3']:
   exe=root/('tests'+opt);run(['rustc','--edition=2024','--test','-C','opt-level='+opt,'-C','overflow-checks=yes','-o',str(exe),str(P/'candidate.rs')]);print(run([str(exe)]).strip())
  source=(P/'candidate.rs').read_text(encoding="utf-8")
  mutations=[('demote-bound','tree.len() < 32','tree.len() <= 32'),('promote-bound','rows.len() >= 64','rows.len() > 64'),('hit-promotes','position.is_err() && rows.len() >= 64','rows.len() >= 64'),('replace-return','Some(std::mem::replace(e.into_mut(), value))','{ *e.into_mut() = value; None }'),('priority-direction','k.cmp(&key)','key.cmp(k)')]
  for name,old,new in mutations:
   assert source.count(old)==1;file=root/(name+'.rs');file.write_text(source.replace(old,new), encoding="utf-8");exe=root/name
   run(['rustc','--edition=2024','--test','-C','opt-level=1','-o',str(exe),str(file)])
   r=subprocess.run([str(exe)],capture_output=True,text=True);assert r.returncode!=0,name
   print('MUTATION',name,'exit',r.returncode, next(line for line in r.stdout.splitlines() if line.startswith('test result:')))
  print(json.dumps({k:v for k,v in result.items() if k!='relocations'},sort_keys=True))
  print('PASS: 12 instruction corruptions; 5 Rust semantic mutations rejected; debug/release boundary tests')
if __name__=='__main__':main()
