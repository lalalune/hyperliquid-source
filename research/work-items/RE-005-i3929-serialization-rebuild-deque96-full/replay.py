#!/usr/bin/env python3
"""MIT. Offline complete-function comparisons; executes authored Rust tests only."""
import hashlib,io,json,os,re,shutil,struct,subprocess,sys,tempfile
from pathlib import Path
import capstone,elftools
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
W=ROOT/'work/deque96-full'; W.mkdir(parents=True,exist_ok=True)
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RANGES={'deque':(0x24e8860,0x24e8a78),'words':(0x2788050,0x27880e7),'scalar':(0x29360e0,0x293617b),'caller':(0x2702730,0x27027fd)}
FLAGS=['--edition=2021','-Coverflow-checks=yes','-Csymbol-mangling-version=v0','-Cllvm-args=-threads=2']
RECORD=sys.argv[1:]==['--record']; assert RECORD or not sys.argv[1:]
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args,cwd=ROOT,check=True):
 r=subprocess.run(list(map(str,args)),cwd=cwd,capture_output=True,text=True,env={**os.environ,'CARGO_BUILD_JOBS':'2'})
 if check and r.returncode: raise RuntimeError(f'{args}: {r.returncode}\n{r.stdout}\n{r.stderr}')
 return r

def keep(name,s):
 if RECORD:(P/name).write_text(s, encoding="utf-8")
 else:assert (P/name).read_text(encoding="utf-8")==s,name

def dump(o):return json.dumps(o,indent=2,sort_keys=True)+'\n'
def span(e,a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
   return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 raise AssertionError(hex(a))
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);MD.detail=True
def instructions(b,a):
 xs=list(MD.disasm(b,a));assert sum(x.size for x in xs)==len(b)
 return xs

def build(d):
 for f in ['model.rs','probe.rs']:shutil.copyfile(P/f,d/f)
 run(['rustc','+1.95.0',*FLAGS,'-Copt-level=3','--crate-type=rlib','--crate-name=size_model','-Cembed-bitcode=yes','-Ccodegen-units=1','-o','libsize_model.rlib','model.rs'],d)
 run(['rustc','+1.95.0',*FLAGS,'-Copt-level=3','--crate-name=deque_probe','-Clto=thin','-Ccodegen-units=3','-Csave-temps','--extern','size_model=libsize_model.rlib','-o','probe','probe.rs'],d)
 out={}
 for p in sorted(d.glob('probe.*.rcgu.o')):
  e=ELFFile(io.BytesIO(p.read_bytes()));sy=e.get_section_by_name('.symtab')
  if not sy:continue
  for s in sy.iter_symbols():
   if s['st_info']['type']!='STT_FUNC' or not s['st_size']:continue
   name=s.name
   key=('scalar' if 'varint_u64_ordered' in name and 'SizeWriter' in name else 'words' if 'Limbs' in name and 'Fields' not in name and 'encode' in name else 'deque' if 'Deque96' in name and 'encode' in name else None)
   if not key:continue
   sec=s['st_shndx'];section=e.get_section(sec);assert s['st_value']==0 and s['st_size']==section['sh_size']
   rel=[]
   for rs in e.iter_sections():
    if isinstance(rs,RelocationSection) and rs['sh_info']==sec:
     sym=e.get_section(rs['sh_link'])
     for r in rs.iter_relocations():rel.append(dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=sym.get_symbol(r['r_info_sym']).name))
   assert key not in out
   out[key]=dict(symbol=name,body=section.data().hex(),relocations=rel)
 assert set(out)=={'deque','words','scalar'}
 return out

def tests(d):
 logs=[]
 for opt in ['0','3']:
  run(['rustc','+1.95.0',*FLAGS,'-Copt-level='+opt,'--crate-type=rlib','--crate-name=size_model','-o',d/'libcheck.rlib',P/'model.rs'])
  run(['rustc','+1.95.0',*FLAGS,'-Copt-level='+opt,'--test','--extern',f'size_model={d}/libcheck.rlib',P/'checks.rs','-o',d/'checks'])
  r=run([d/'checks','--nocapture','--test-threads=1']);logs.append('opt-level='+opt+'\n'+re.sub(r'finished in [0-9.]+s', 'finished in <elapsed>s', r.stdout))
 # Mutate actual candidate sources; all original controls remain enabled.
 mutants=[('omit-count','probe.rs','length_ordered(e,self.0.len())?;',''),('reverse-rows','probe.rs','self.0.iter()','self.0.iter().rev()'),('omit-tail','model.rs','self.v.encode(e)?;',''),('wrong-marker','model.rs','w.write(&[251])?;','w.write(&[250])?;'),('wrong-threshold','model.rs','if v < 251','if v < 250'),('atomic-fixed-overflow','model.rs','self.bytes_written += bytes.len();','self.bytes_written = self.bytes_written.wrapping_add(bytes.len());')]
 for name,file,old,new in mutants:
  m=d/name;m.mkdir()
  for f in ['model.rs','probe.rs','checks.rs']:shutil.copyfile(P/f,m/f)
  s=(m/file).read_text(encoding="utf-8");assert old in s;(m/file).write_text(s.replace(old,new), encoding="utf-8")
  run(['rustc','+1.95.0',*FLAGS,'-Copt-level=3','--crate-type=rlib','--crate-name=size_model','-o','libcheck.rlib','model.rs'],m)
  run(['rustc','+1.95.0',*FLAGS,'-Copt-level=3','--test','--extern','size_model=libcheck.rlib','checks.rs','-o','checks'],m)
  r=run([m/'checks','--test-threads=1'],m,False);assert r.returncode!=0,name
  logs.append('compiled mutation rejected: '+name+'\n')
 return '\n'.join(logs)

def main():
 if not RECORD:
  entries=(P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines()
  for line in entries:
   digest,name=line.split('  ',1);assert sha((P/name).read_bytes())==digest,name
  assert {line.split('  ',1)[1] for line in entries}=={x.name for x in P.iterdir() if x.is_file() and x.name!='MANIFEST.sha256'}
 target=ROOT/'artifacts/node/115/hl-node';data=target.read_bytes();assert sha(data)==SHA
 e=ELFFile(io.BytesIO(data))
 frames=run(['readelf','-W','--debug-dump=frames-interp',target]).stdout
 fdes={int(m[1],16):int(m[2],16) for line in frames.splitlines() if (m:=re.search(r'FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)',line))}
 dyn={r['r_offset']:r['r_addend'] for sec in e.iter_sections() if isinstance(sec,RelocationSection) and sec.is_RELA() for r in sec.iter_relocations() if r['r_info_type']==8}
 assert dyn[0x64df520]==0x1681da0
 obs={}; bodies={};disasm=[]
 for key,(a,b) in RANGES.items():
  assert fdes[a]==b;body=span(e,a,b-a);bodies[key]=body;xs=instructions(body,a);bounds={i.address for i in xs};branches=[];refs=[]
  for i in xs:
   if i.group(capstone.CS_GRP_JUMP):
    assert i.operands[0].type==capstone.CS_OP_IMM and i.operands[0].imm in bounds
    branches.append([hex(i.address),i.mnemonic,hex(i.operands[0].imm)])
   if i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM:
    refs.append(dict(offset=i.address-a+i.imm_offset,type='call',to=hex(i.operands[0].imm)))
   for op in i.operands:
    if op.type==capstone.CS_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP:
     dest=i.address+i.size+op.mem.disp
     refs.append(dict(offset=i.address-a+i.disp_offset,type='GOT' if i.mnemonic=='call' else 'data',to=hex(dest)))
  obs[key]=dict(start=hex(a),end=hex(b),sha256=sha(body),length=len(body),instructions=len(xs),branches=branches,references=refs)
  if key=='deque':disasm=[f'{i.address:x} {i.bytes.hex():30s} {i.mnemonic} {i.op_str}'.rstrip() for i in xs]
 assert [r['to'] for r in obs['deque']['references']]==['0x29360e0','0x2788050','0x2788050','0x643b688','0x64df520']
 assert any(r['to']=='0x24e8860' and r['offset']==0xa2 for r in obs['caller']['references'])
 locations=[]
 for va in [0x643b688,0x6440bd8]:
  pathptr,n,line,col=struct.unpack('<QQII',span(e,va,24));pathptr=dyn.get(va,pathptr)
  locations.append(dict(va=hex(va),path=span(e,pathptr,n).decode(),line=line,column=col))
 keep('observations.json',dump(dict(artifact_sha256=SHA,functions=obs,panic_slot={'0x64df520':'0x1681da0'},panic_locations=locations)))
 keep('target.asm','\n'.join(disasm)+'\n')
 with tempfile.TemporaryDirectory(dir=W,prefix='build-a-') as aa,tempfile.TemporaryDirectory(dir=W,prefix='build-b-') as bb:
  first=build(Path(aa));second=build(Path(bb));assert first==second
  checks=tests(Path(aa))
 results={};corruptions=0
 for key,c in first.items():
  a,b=RANGES[key];body=bytes.fromhex(c['body']);targetbody=bodies[key];rels=c['relocations'];refs=obs[key]['references'];assert len(rels)==len(refs)
  bindings=[]
  for r,ref in zip(rels,refs):
   assert r['addend']==-4 and r['type'] in [2,4,9]
   role=('scalar' if 'varint_u64_ordered' in r['symbol'] else 'words' if 'Limbs' in r['symbol'] else 'overflow' if 'panic_const_add_overflow' in r['symbol'] else 'source-location')
   expected={'scalar':'0x29360e0','words':'0x2788050','overflow':'0x64df520'}
   if role in expected: assert ref['to']==expected[role]
   else:assert ref['type']=='data'
   bindings.append(dict(**r,target_reference=ref,role=role,independently_placed=False))
  rec=dict(source_symbol=c['symbol'],source_length=len(body),target_length=len(targetbody),source_sha256=sha(body),target_sha256=sha(targetbody),relocations=bindings,raw_identity=False)
  if len(body)==len(targetbody):
   mask={i for r in rels for i in range(r['offset'],r['offset']+4)}
   assert [r['offset'] for r in rels]==[r['offset'] for r in refs]
   diff=[i for i,(x,y) in enumerate(zip(body,targetbody)) if i not in mask and x!=y]
   rec.update(mode='aligned',raw_equal_bytes=sum(x==y for x,y in zip(body,targetbody)),unmasked_bytes=len(body)-len(mask),non_relocation_differences=diff)
   assert not diff,(key,diff)
   for i in range(len(body)):
    bad=bytearray(targetbody);bad[i]^=1
    if i not in mask:assert any(x!=y for j,(x,y) in enumerate(zip(body,bad)) if j not in mask)
    else:
     r=next(r for r in rels if r['offset']<=i<r['offset']+4);o=r['offset']
     assert struct.unpack_from('<i',bad,o)!=struct.unpack_from('<i',targetbody,o)
    corruptions+=1
  else:rec.update(mode='extent-mismatch',aligned_credit=0)
  results[key]=rec
  keep(key+'.compiled.hex',body.hex()+'\n')
 keep('comparison.json',dump(results))
 keep('checks.log',checks)
 summary=dict(two_builds_identical=True,static_byte_corruptions_rejected=corruptions,compiled_mutations_rejected=6,full_deque_identity=False,helper_identity=False,rustc=run(['rustc','+1.95.0','-Vv']).stdout,readelf=run(['readelf','--version']).stdout.splitlines()[0],capstone=capstone.__version__,pyelftools=elftools.__version__,flags=FLAGS+['-Copt-level=3','-Clto=thin','-Ccodegen-units=3'])
 keep('validation.json',dump(summary))
 print(dump({k:{f:r[f] for f in ['source_length','target_length','mode']} for k,r in results.items()}))
 print(f'PASS: two builds, offline tests, six compiled mutations, {corruptions} static corruptions; full identity false')
if __name__=='__main__':main()
