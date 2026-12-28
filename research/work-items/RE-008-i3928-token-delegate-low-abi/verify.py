#!/usr/bin/env python3
"""Rebuild an unmatched #115 TokenDelegate candidate; award no window credit."""
import argparse, hashlib, importlib.util, json, os, pathlib, subprocess, sys, tempfile
HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[2]
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path); m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
base=load('staking_byte_base',HERE.parent/'RE-008-node115-staking-identity-batch-1/verify.py')
prior=load('token_target',HERE.parent/'RE-010-node115-token-delegate-lock-deadline/verify.py')
FLAGS=['--edition=2024','--crate-type=lib','--crate-name=token_low','-Copt-level=3','-Coverflow-checks=yes','-Crelocation-model=pie']
def run(cmd,**kw):
 p=subprocess.run(cmd,capture_output=True,text=True,**kw)
 if p.returncode:raise AssertionError(p.stdout+p.stderr)
 return p.stdout

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--rebuild',action='store_true');ap.add_argument('--write',action='store_true');a=ap.parse_args()
 node=base.Node();assert node.fdes({prior.OWNER})[prior.OWNER]==720
 target=node.read(prior.OWNER,720)
 image=prior.load_image();prior.check_static(image)
 rows=[]
 for kind in range(256):
  case=dict(prior.BASE,undelegate=kind,self=0,scenario=f'raw_{kind}')
  result=prior.run(image,dict(prior.SLOTS),case,{})
  assert result['out_tag']=='0x1a2'
  event=next(e for e in result['events'].split(';') if e.startswith('delegate:'))
  parts=event.split(':');assert parts[3:]==['500','user','other','3','ok']
  rows.append(f'{kind},{parts[1]},{parts[2]}')
 source=(HERE/'probe.rs').read_text(encoding="utf-8")
 with tempfile.TemporaryDirectory(dir=ROOT/'work',prefix='token-low-') as folder:
  folder=pathlib.Path(folder);(folder/'checks.rs').write_bytes((HERE/'checks.rs').read_bytes())
  (folder/'target.csv').write_text('\n'.join(rows)+'\n', encoding="utf-8")
  def build(text):
   (folder/'probe.rs').write_text(text, encoding="utf-8")
   run(['rustc','+1.95.0',*FLAGS,'--emit=obj','probe.rs','-o','probe.o'],cwd=folder)
   obj=base.Object((folder/'probe.o').read_bytes())
   obj.symbols=[(name or obj.names[section],kind,section,value,size) for name,kind,section,value,size in obj.symbols]
   body,rel=obj.function('token_delegate')
   return body,rel,obj
  body,rel,obj=build(source);body2,rel2,_=build(source);assert (body,rel)==(body2,rel2)
  disassembly=run(['objdump','-dr','probe.o'],cwd=folder)
  literals=[obj.body(obj.heads[sec])[value:value+8].hex() for name,kind,sec,value,size in obj.symbols if name.startswith('.LCPI')]
  assert node.read(prior.LOCK_CONSTANT,8).hex() in literals
  env=dict(os.environ,TARGET_ROWS=str(folder/'target.csv'))
  def behavior(text):
   (folder/'probe.rs').write_text(text, encoding="utf-8")
   run(['rustc','+1.95.0','--edition=2024','--test','-Copt-level=3','probe.rs','-o','checks'],cwd=folder)
   return subprocess.run([str(folder/'checks'),'--test-threads=1'],cwd=folder,env=env,capture_output=True,text=True)
  result=behavior(source);assert result.returncode==0,result.stdout+result.stderr
  print(result.stdout.strip())
  controls=[]
  for name,old,new in [('unchecked_payload','Mode::Unchecked(x as u64)','Mode::Unchecked(0)'),('delegate_tag','0=>Mode::Delegate(false)','0=>Mode::Undelegate(0)'),('chain_offset','pad2:[u8;0xb16]','pad2:[u8;0xb17]')]:
   assert old in source
   changed=source.replace(old,new);changed_body,_,_=build(changed)
   assert changed_body!=body
   outcome=behavior(changed);assert outcome.returncode!=0
   controls.append(dict(name=name,compiled_length=len(changed_body),compiled_sha256=base.digest(changed_body),test_rejected=True))
   print('rejected source control:',name)
  variants=[]
  for name,old,new in [('u8_payload','Unchecked(u64)','Unchecked(u8)'),('default_enum_repr','#[repr(u64)]','')]:
   changed=source.replace(old,new)
   if name=='u8_payload':changed=changed.replace('Mode::Unchecked(x as u64)','Mode::Unchecked(x)')
   code,_,_=build(changed);variants.append(dict(name=name,length=len(code),sha256=base.digest(code)))
  record=dict(target_sha256=base.TARGET,component='staking',issue=3928,slice='A: below 0x3000000',start=prior.OWNER,end=prior.OWNER_END,target_length=720,target_body_sha256=base.digest(target),candidate_length=len(body),candidate_sha256=base.digest(body),comparison='extent-mismatch; raw prefix comparison only; no normalization or placement',raw_prefix_differences=sum(x!=y for x,y in zip(body,target)),uncompared_tail_bytes=abs(len(body)-720),matched_fdes=0,credited_bytes=0,flags=FLAGS,compiler=run(['rustc','+1.95.0','--version']).strip(),relocations=[list(r) for r in rel],literal_hex=literals,target_literal_va=prior.LOCK_CONSTANT,helper_equivalence=False,behavior='256 interpreted non-self action kinds versus source-built wrapper with recording helpers; no target execution',controls=controls,variants=variants)
  output=json.dumps(record,indent=2)+'\n'
  if a.write:
   (HERE/'records.json').write_text(output, encoding="utf-8");(HERE/'candidate.hex').write_text(body.hex()+'\n', encoding="utf-8");(HERE/'target-kinds.csv').write_text('\n'.join(rows)+'\n', encoding="utf-8")
   (HERE/'candidate.objdump.txt').write_text(disassembly, encoding="utf-8")
  else:
   assert (HERE/'records.json').read_text(encoding="utf-8")==output
   assert bytes.fromhex((HERE/'candidate.hex').read_text(encoding="utf-8"))==body
   assert (HERE/'target-kinds.csv').read_text(encoding="utf-8")=='\n'.join(rows)+'\n'
 print(f'target {base.TARGET}; candidate {len(body)} vs 720 bytes; no matched FDEs or credited bytes')
 print('two builds agree; 256 target-derived cases pass; 3 source controls rejected; 2 variants retained')
if __name__=='__main__':main()
