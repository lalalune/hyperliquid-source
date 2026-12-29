#!/usr/bin/env python3
"""Offline compiler comparison; runs authored Rust only, never captured code."""
import hashlib,io,json,os,subprocess,tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);MD.detail=True

def sha(b):return hashlib.sha256(b).hexdigest()
def run(args,cwd,ok=True):
 r=subprocess.run(args,cwd=cwd,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_NET_OFFLINE='true'))
 if ok and r.returncode:raise RuntimeError((args,r.returncode,r.stdout))
 return r

def decoded(b,a):
 ins=list(MD.disasm(b,a));assert sum(i.size for i in ins)==len(b)
 return ins

def object_record(path):
 b=path.read_bytes();e=ELFFile(io.BytesIO(b));st=e.get_section_by_name('.symtab');s=next(s for s in st.iter_symbols() if s.name=='approval')
 sec=e.get_section(s['st_shndx']);body=sec.data()[s['st_value']:s['st_value']+s['st_size']];rels=[]
 for rs in e.iter_sections():
  if rs['sh_type']=='SHT_RELA' and rs['sh_info']==s['st_shndx']:
   for r in rs.iter_relocations():
    t=st.get_symbol(r['r_info_sym']);name=t.name or e.get_section(t['st_shndx']).name
    rels.append(dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=name))
 return dict(bytes=body.hex(),length=len(body),sha256=sha(body),relocations=rels,instructions=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in decoded(body,0)])

def compile_record(dest):
 args=['rustc','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=1','candidate.rs','-o',str(dest)]
 run(args,P);return object_record(dest)

def main():
 obs=json.loads((P/'observations.json').read_text(encoding="utf-8"))
 assert obs['target_sha256']==SHA
 for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
  digest,name=line.split('  ',1);assert sha((P/name).read_bytes())==digest,name
 artifact=P.parents[2]/'artifacts/node/115/hl-node'
 artifact=artifact if artifact.is_file() else None
 if artifact:
  b=artifact.read_bytes();assert sha(b)==SHA
  for s in obs['slices']:assert b[s['offset']:s['offset']+len(bytes.fromhex(s['bytes']))].hex()==s['bytes'],s['role']
  print('Full #115 artifact digest and focused slices verified')
 else:print('Isolated replay: retained focused slices only; full artifact unavailable')
 for r in obs['dynamic_relocations']:
  raw=bytes.fromhex(next(s['bytes'] for s in obs['slices'] if s['role']=='rela '+r['slot']))
  assert int.from_bytes(raw[:8],'little')==int(r['slot'],16)
  assert int.from_bytes(raw[8:16],'little')==8==r['type']
  assert int.from_bytes(raw[16:24],'little')==int(r['target'],16)
 assert next(r['target'] for r in obs['dynamic_relocations'] if r['slot']=='0x64e7a90')=='0x4527670'
 caller=next(s for s in obs['slices'] if s['role']=='caller DEX branch')
 ci=decoded(bytes.fromhex(caller['bytes']),int(caller['va'],16))[-1]
 assert ci.address==0x2c20853 and ci.mnemonic=='call' and ci.address+ci.size+ci.operands[0].mem.disp==0x64e7a90
 target=bytes.fromhex(obs['slices'][0]['bytes']);assert sha(target)==obs['target_body_sha256']
 ins=decoded(target,0x4527670);starts={i.address for i in ins}
 for i in ins:
  if i.group(capstone.CS_GRP_JUMP):assert i.operands[0].imm in starts
 calls=[hex(i.operands[0].imm) for i in ins if i.mnemonic=='call' and i.operands[0].type==capstone.x86.X86_OP_IMM]
 assert calls==['0x44e0810','0x35bea90','0x455ada0','0x44e0810','0x63f0a50']
 fde=bytes.fromhex(next(s['bytes'] for s in obs['slices'] if s['role']=='fde'))
 va=obs['fde_va'];assert va+8+int.from_bytes(fde[8:12],'little',signed=True)==0x4527670
 assert int.from_bytes(fde[12:16],'little')==433
 controls=0
 for j in range(len(target)):
  bad=bytearray(target);bad[j]^=1;assert sha(bad)!=obs['target_body_sha256'];controls+=1
 print(f'Complete 433-byte FDE decoded; {controls} byte fingerprint controls rejected (not behavior tests)')
 with tempfile.TemporaryDirectory(prefix='.approval-check-',dir=P) as tmp:
  d=Path(tmp);a=compile_record(d/'a.o');b=compile_record(d/'b.o');assert a==b==obs['compiler']
  assert (d/'a.o').read_bytes()==(d/'b.o').read_bytes()
  print(f"Two identical compiler objects; complete candidate {a['length']} bytes versus target 433: extent mismatch, no masks")
  assert {r['symbol'] for r in a['relocations']}=={'tree_search','ring_search','no_dex'}
  for opt in ['0','3']:
   r=run(['rustc','--edition=2021','--test','-C','opt-level='+opt,'-C','overflow-checks=yes','candidate.rs','-o',str(d/'test')],P)
   if r.stdout:print(r.stdout.strip())
   out=run([str(d/'test'),'--nocapture'],P).stdout;assert '336896 value/ring-wrap cases' in out;assert '1 passed; 0 failed' in out
   print('debug' if opt=='0' else 'optimized',': 336896 cases and boundary controls passed; expected bounds panics caught')
  source=(P/'candidate.rs').read_text(encoding="utf-8");(d/'checks.rs').write_bytes((P/'checks.rs').read_bytes())
  mutations=[('missing','flag==2','flag==3'),('wrap','physical >= rows.capacity','physical > rows.capacity'),('bit','flag&1 != 0','flag&2 != 0'),('tree-width','s.miss as u32 == 1','s.miss == 1'),('payload','out.tag=0x19d;return out','out.tag=0x19d;out.class=0;return out')]
  for label,old,new in mutations:
   assert old in source;(d/'candidate.rs').write_text(source.replace(old,new), encoding="utf-8")
   run(['rustc','--edition=2021','--test','-C','opt-level=0','-C','overflow-checks=yes','candidate.rs','-o',str(d/'mutant')],d)
   result=run([str(d/'mutant')],d,False);assert result.returncode!=0 and 'FAILED' in result.stdout,label
   print('Semantic mutant rejected:',label)
 print('PASS: native allocation, error destruction, unwind and helper implementations remain open')
if __name__=='__main__':main()
