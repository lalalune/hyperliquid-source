#!/usr/bin/env python3
"""Offline static verification; only authored Rust tests execute. MIT."""
import argparse, hashlib, io, json, re, subprocess
from pathlib import Path
import capstone, elftools
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
W=ROOT/'work/w38/replay'
TARGET=ROOT/'artifacts/node/115/hl-node'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x24e8860,0x24e8a78
RANGES={START:END,0x2788050:0x27880e7,0x29360e0:0x293617b,0x2702730:0x27027fd}
def sha(b):return hashlib.sha256(b).hexdigest()
def run(cmd):
 p=subprocess.run(list(map(str,cmd)),cwd=ROOT,capture_output=True,text=True)
 if p.returncode:raise RuntimeError(f'{cmd}: exit {p.returncode}\n{p.stdout}\n{p.stderr}')
 return p.stdout

def span(e,a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
   return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 raise AssertionError(hex(a))
ANCHORS={0x24e8877:'4c8b6e18',0x24e888c:'e84fd84400',0x24e88a2:'498b1424',0x24e88a6:'498b4c2410',0x24e88f3:'498b442408',0x24e88fc:'49c1e705',0x24e8978:'4883c014',0x24e8984:'0f104338',0x24e8993:'0f104318',0x24e89bb:'e890f62900',0x24e89d7:'e874f62900',0x24e89ee:'4883f8ff',0x24e89fd:'4883c360',0x24e8a62:'48c70308000000'}
def anchors(b):
 for a,h in ANCHORS.items():assert b[a-START:a-START+len(bytes.fromhex(h))]==bytes.fromhex(h),hex(a)
def static():
 data=TARGET.read_bytes();assert sha(data)==SHA
 e=ELFFile(io.BytesIO(data));md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 frames=run(['readelf','-W','--debug-dump=frames-interp',TARGET])
 fdes={int(m[1],16):int(m[2],16) for line in frames.splitlines() if (m:=re.search(r'FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)',line))}
 out=[];asm=[]
 for a,b in RANGES.items():
  assert fdes[a]==b
  body=span(e,a,b-a);ins=list(md.disasm(body,a));assert sum(i.size for i in ins)==len(body)
  boundaries={i.address for i in ins};edges=[];calls=[]
  for i in ins:
   if i.mnemonic.startswith('j') and i.operands[0].type==2:
    assert i.operands[0].imm in boundaries
    edges.append([hex(i.address),i.mnemonic,hex(i.operands[0].imm)])
   if i.mnemonic=='call':calls.append([hex(i.address),i.op_str])
  out.append(dict(start=hex(a),end=hex(b),length=b-a,sha256=sha(body),instructions=len(ins),branches=edges,calls=calls))
  asm.extend(f'{i.address:x}: {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)
 body=span(e,START,END-START);anchors(body)
 rejects=0
 for a in ANCHORS:
  mutated=bytearray(body);mutated[a-START]^=1
  try:anchors(mutated)
  except AssertionError:rejects+=1
 assert rejects==len(ANCHORS)
 # Candidate xrefs admitted only at decoded instruction boundaries of real FDEs.
 text=e.get_section_by_name('.text');tb=text.data();base=text['sh_addr'];xrefs=[]
 for m in re.finditer(b'\xe8',tb):
  off=m.start()
  if off+5>len(tb) or base+off+5+int.from_bytes(tb[off+1:off+5],'little',signed=True)!=START:continue
  va=base+off;owners=[(a,b) for a,b in fdes.items() if a<=va<b]
  for a,b in owners:
   ins=list(md.disasm(span(e,a,b-a),a))
   if sum(i.size for i in ins)!=b-a:continue
   if any(i.address==va and i.mnemonic=='call' and i.operands[0].imm==START for i in ins):xrefs.append([hex(va),hex(a)])
 assert xrefs==[['0x27027d1','0x2702730']]
 slots={r['r_offset']:r['r_addend'] for sec in e.iter_sections() if isinstance(sec,RelocationSection) for r in sec.iter_relocations() if r['r_offset']==0x64df520}
 assert len(slots)==1
 return dict(target_sha256=SHA,functions=out,direct_callers=xrefs,panic_slot={hex(k):hex(v) for k,v in slots.items()},anchor_mutations_rejected=rejects), '\n'.join(asm)+'\n'

def rust():
 base=['rustc','+1.95.0','--edition=2021','-Coverflow-checks=yes']
 logs=[];objects=[]
 for mode,opt in [('debug','0'),('release','3')]:
  run(base+['-Copt-level='+opt,'--test',P/'model.rs','-o',W/'checks'])
  logs.append(mode+'\n'+run([W/'checks','--nocapture','--test-threads=1']))
 for k in [1,2]:
  obj=W/f'probe{k}.o';run(base+['-Copt-level=3','--crate-type=lib','--emit=obj',P/'model.rs','-o',obj])
  e=ELFFile(io.BytesIO(obj.read_bytes()));syms=e.get_section_by_name('.symtab');functions={}
  for name in ['deque_len','vector_len','deque_spans']:
   s=next(s for s in syms.iter_symbols() if s.name==name);b=e.get_section(s['st_shndx']).data()[s['st_value']:s['st_value']+s['st_size']]
   functions[name]=dict(length=len(b),sha256=sha(b),hex=b.hex())
  objects.append(functions)
 assert objects[0]==objects[1]
 assert objects[0]['deque_len']['hex']=='488b4718c3'
 assert objects[0]['vector_len']['hex']=='488b4710c3'
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 probe=list(md.disasm(bytes.fromhex(objects[0]['deque_spans']['hex']),0))
 reads=sorted(o.mem.disp for i in probe if i.mnemonic=='mov' for o in i.operands[1:] if o.type==3 and i.reg_name(o.mem.base)=='rsi')
 assert reads==[0,8,16,24]
 objects[0]['deque_spans']['input_header_read_offsets']=reads
 probe_asm='\n'.join(f'{i.address:x}: {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip() for i in probe)+'\n'
 (W/'probe.asm').write_text(probe_asm, encoding="utf-8")
 source=(P/'model.rs').read_text(encoding="utf-8")
 mutants={
  'raw-quad-width':('for v in r.first.into_iter().chain(r.second) { trace.push(v); integer(n,v)?; }','for v in r.first.into_iter().chain(r.second) { trace.push(v); add(n,8)?; }'),
  'reversed-quad-order':('r.first.into_iter().chain(r.second) { trace.push(v);','r.second.into_iter().chain(r.first) { trace.push(v);'),
  'reverse-deque':('for r in x {','for r in x.iter().rev() {'),
  'missing-flag':('add(n,1)?;\n    }','// omitted flag\n    }'),
  'whole-varint-atomic':('add(n,1)?;\n    let tail=','let tail='),
  'wrong-fixed-width':('add(n,20)?;','add(n,21)?;'),
 }
 # Atomic variant must preserve successful widths but lose target partial commit.
 mutants['whole-varint-atomic']=(mutants['whole-varint-atomic'][0],mutants['whole-varint-atomic'][1])
 rejected=[]
 for name,(old,new) in mutants.items():
  assert source.count(old)==1,(name,source.count(old))
  s=source.replace(old,new)
  if name=='whole-varint-atomic':s=s.replace('add(n,tail)','add(n,tail+1)')
  path=W/'mutant.rs';path.write_text(s, encoding="utf-8")
  run(base+['-Copt-level=3','--test',path,'-o',W/'mutant'])
  p=subprocess.run([str(W/'mutant'),'--test-threads=1'],capture_output=True,text=True)
  assert p.returncode!=0 and 'test result: FAILED' in p.stdout,name
  failed=[line for line in p.stdout.splitlines() if line.startswith('test tests::') and 'FAILED' in line]
  rejected.append(dict(name=name,exit=p.returncode,failed=sorted(failed)))
 return dict(probes=objects[0],two_builds_equal=True,compiled_mutants=rejected,rustc=run(['rustc','+1.95.0','--version']).strip(),python=run(['python3','--version']).strip(),capstone=capstone.__version__,pyelftools=elftools.__version__,binutils=run(['objdump','--version']).splitlines()[0],flags=base[2:]+['-Copt-level=0 (tests)','-Copt-level=3 (tests and probes)','--emit=obj --crate-type=lib (probes)']), '\n'.join(logs)

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');a=ap.parse_args();W.mkdir(parents=True,exist_ok=True)
 observations,assembly=static();compilation,log=rust()
 for name,data in [('measurements.json',json.dumps(dict(static=observations,rust=compilation),indent=2)+'\n'),('target.asm',assembly),('probe.asm',(W/'probe.asm').read_text(encoding="utf-8"))]:
  if a.write:(P/name).write_text(data, encoding="utf-8")
  else:assert (P/name).read_text(encoding="utf-8")==data,name
 print(log,end='');print('PASS static FDE/CFG/xrefs, 14 byte controls, two ABI builds, 6 compiled counterexamples')
if __name__=='__main__':main()
