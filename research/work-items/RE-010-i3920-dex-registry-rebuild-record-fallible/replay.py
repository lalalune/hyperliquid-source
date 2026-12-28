#!/usr/bin/env python3
"""Offline static validation and tests of independently authored Rust only."""
import hashlib,io,json,os,subprocess,sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]
P=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
H=lambda b:hashlib.sha256(b).hexdigest()
def evidence():
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
 assert H(data)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
 elf=ELFFile(io.BytesIO(data))
 def read(a,n):
  s=next(s for s in elf.iter_sections() if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
  off=s['sh_offset']+a-s['sh_addr'];return data[off:off+n],off
 _,fdes,_=fde_extents(data)
 f=next(f for f in fdes if f['start']==0x2bc06a0); assert f['end']==0x2bc08f9
 body,off=read(f['start'],f['end']-f['start'])
 md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
 ins=list(md.disasm(body,f['start']));assert sum(i.size for i in ins)==len(body)
 by={i.address:i for i in ins}
 gates={0x2bc06c1:'cmp byte ptr [rdx + 0xb], 0',0x2bc0710:'cmp byte ptr [r14 + 0xb], 1',0x2bc075e:'cmp byte ptr [r14 + 0xb], 1',0x2bc07ab:'cmp byte ptr [r14 + 0xb], 1',0x2bc07ed:'cmp byte ptr [r14 + 0xb], 0',0x2bc0878:'cmp byte ptr [r14 + 0xb], 1'}
 for a,s in gates.items(): assert by[a].mnemonic+' '+by[a].op_str==s
 calls=[[hex(i.address),i.op_str] for i in ins if i.mnemonic=='call']
 assert len(calls)==12
 assert [v for _,v in calls]==['0x25e7670','0x25e7940','0x25e8750','0x226f130','0x25e8750','0x226f130','0x25e8750','0x25e9c70','0x25e8750','0x25e8750','0x25e8750','0x226a240']
 for i in ins:
  if i.mnemonic.startswith('j') and i.op_str.startswith('0x'): assert int(i.op_str,16) in by
 table,_=read(0x60922c,16)
 corpus=ROOT/'research/work-items/RE-007-hip3-disabled-state-codec-115/record-cases.tsv'
 return dict(target=H(data),start=hex(f['start']),end=hex(f['end']),file_offset=hex(off),body_sha256=H(body),gates={hex(a):{'bytes':by[a].bytes.hex(),'instruction':s} for a,s in gates.items()},calls=calls,tag_table=table.hex(),corpus_sha256=H(corpus.read_bytes()))
def run(args,env):
 p=subprocess.run(args,cwd=ROOT,env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
 if p.returncode: print(p.stdout);raise RuntimeError((args,p.returncode))
 return p.stdout
if __name__=='__main__':
 observed=evidence()
 assert observed==json.loads((P/'observations.json').read_text(encoding="utf-8"))
 env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_NET_OFFLINE='true',REPO_ROOT=str(ROOT))
 target=ROOT/'work/w38-record-fallible/target';target.mkdir(parents=True,exist_ok=True)
 for profile in ['debug','release']:
  flags=[] if profile=='debug' else ['--release']
  print(run(['cargo','test','--offline','--locked','--manifest-path','src/node115-hip3-disabled-record/Cargo.toml','--target-dir',str(target)]+flags,env))
  run(['cargo','build','--offline','--locked','--manifest-path','src/node115-hip3-disabled-record/Cargo.toml','--target-dir',str(target)]+flags,env)
  d=target/f'candidate-{profile}';d.mkdir(exist_ok=True)
  wrapper='pub use node115_hip3_disabled_record::DisabledState;\n#[path='+json.dumps(str(P/'candidate.rs'))+'] pub mod fallible;\n'
  (d/'lib.rs').write_text(wrapper, encoding="utf-8")
  lib=d/'librecord_fallible.rlib'
  run(['rustc','--edition=2024','--crate-type=rlib','--crate-name=record_fallible',str(d/'lib.rs'),'--extern',f'node115_hip3_disabled_record={target/profile}/libnode115_hip3_disabled_record.rlib','-L',f'dependency={target/profile}/deps','-C',f'opt-level={0 if profile=="debug" else 3}','-o',str(lib)],env)
  exe=target/f'checks-{profile}'
  run(['rustc','--edition=2024','--test',str(P/'checks.rs'),'--extern',f'record_fallible={lib}','-L',f'dependency={target/profile}/deps','-C',f'opt-level={0 if profile=="debug" else 3}','-o',str(exe)],env)
  print(run([str(exe),"--nocapture"],env))
 # Compile semantic mutants of the production module; tests must reject all.
 src=(P/'candidate.rs').read_text(encoding="utf-8")
 changes=[('cached-flag','sink.flag()','cached_flag'),
          ('enum-key','if sink.flag() != 0','if sink.flag() == 1'),
          ('error-layout','Err([ERROR, words[0], words[1]])','Err([words[0], ERROR, words[1]])'),
          ('aggregate-error','Err(words)','Err([ERROR, words[0], words[1]])')]
 dep=target/'release/libnode115_hip3_disabled_record.rlib'
 for name,old,new in changes:
  assert old in src
  d=target/name;d.mkdir(exist_ok=True)
  mutated=src.replace(old,new)
  if name=='cached-flag': mutated=mutated.replace('let map = cached_flag != 0;', 'let cached_flag = sink.flag(); let map = cached_flag != 0;')
  (d/'fallible.rs').write_text(mutated, encoding="utf-8")
  (d/'lib.rs').write_text('pub use node115_hip3_disabled_record::DisabledState; pub mod fallible;', encoding="utf-8")
  lib=d/'librecord_fallible.rlib'
  run(['rustc','--edition=2024','--crate-type=rlib','--crate-name=record_fallible',str(d/'lib.rs'),'--extern',f'node115_hip3_disabled_record={dep}','-L',f'dependency={target}/release/deps','-o',str(lib)],env)
  exe=d/'checks'
  run(['rustc','--edition=2024','--test',str(P/'checks.rs'),'--extern',f'record_fallible={lib}','-L',f'dependency={target}/release/deps','-o',str(exe)],env)
  result=subprocess.run([str(exe)],env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
  assert result.returncode!=0,(name,result.stdout)
  if name=='cached-flag':
   assert 'test retained_target_vectors ... ok' in result.stdout
   assert 'test flag_reload_after_each_callback ... FAILED' in result.stdout
  (d/'rejected.log').write_text(result.stdout, encoding="utf-8")
  print('semantic mutant rejected:',name)
 print('PASS: exact FDE, six flag reloads, 12 call sites; 420 retained cases and 11264 flag schedules with every failure prefix, debug/release')
