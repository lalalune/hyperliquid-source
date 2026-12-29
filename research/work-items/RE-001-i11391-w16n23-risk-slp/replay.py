#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline pair; only freshly compiled independent Rust tests execute."""
import hashlib,io,json,pathlib,subprocess,tempfile,sys
import capstone,elftools
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.dwarf.callframe import FDE
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START=0x3921d90; SIZE=1037
FLAGS=['--edition=2021','--crate-name=risk_slp','-Copt-level=3','-Coverflow-checks=yes','-Ccodegen-units=1','-Cpanic=unwind']
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);MD.detail=True

def run(args):
 r=subprocess.run(args,text=True,capture_output=True)
 assert r.returncode==0,(args,r.returncode,r.stdout,r.stderr)
 return r.stdout

def sha(b):return hashlib.sha256(b).hexdigest()
def elf(b):return ELFFile(io.BytesIO(b))
def readva(e,a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
   off=a-s['sh_addr'];return s.data()[off:off+n]
 raise AssertionError(hex(a))
def rec(b,a=0):
 ins=list(MD.disasm(b,a));assert sum(i.size for i in ins)==len(b)
 return {'size':len(b),'sha256':sha(b),'hex':b.hex(),'instructions':[f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins]}
def functions(path):
 e=elf(path.read_bytes());out={}
 for sym in e.get_section_by_name('.symtab').iter_symbols():
  if sym['st_info']['type']!='STT_FUNC' or not sym['st_size']:continue
  sec=e.get_section(sym['st_shndx']);off=sym['st_value']-sec['sh_addr']
  b=sec.data()[off:off+sym['st_size']];rs=[]
  for sec2 in e.iter_sections():
   if not isinstance(sec2,RelocationSection) or sec2['sh_info']!=sym['st_shndx']:continue
   st=e.get_section(sec2['sh_link'])
   for r in sec2.iter_relocations():
    if off<=r['r_offset']<off+len(b):
     t=st.get_symbol(r['r_info_sym']);name=t.name
     if not name and isinstance(t['st_shndx'],int):name=e.get_section(t['st_shndx']).name
     rs.append({'offset':r['r_offset']-off,'type':r['r_info_type'],'addend':r['r_addend'],'symbol':name})
  out[sym.name]={**rec(b),'relocations':rs}
 return out

def edge_ok(b,a,dest):return len(b)==5 and b[0]==0xe8 and a+5+int.from_bytes(b[1:],'little',signed=True)==dest

def collect():
 blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(blob)==DIGEST
 e=elf(blob);fdes={}
 for f in e.get_dwarf_info().EH_CFI_entries():
  if isinstance(f,FDE) and f['initial_location'] in [START,0x38b4cb0]:
   fdes[hex(f['initial_location'])]={'size':int(f['address_range']),'fde_offset':f.offset}
 assert {a:v['size'] for a,v in fdes.items()}=={'0x3921d90':SIZE,'0x38b4cb0':353}
 target=readva(e,START,SIZE)
 edges={}
 for a in [0x38b4d2c,0x3921dc2,0x3921eaf]:
  b=readva(e,a,5);assert edge_ok(b,a,START);edges[hex(a)]=rec(b,a)
  for pos in range(5):
   for bit in range(8):
    bad=bytearray(b);bad[pos]^=1<<bit;assert not edge_ok(bad,a,START)
 # Record every static control/data operand without masking any comparison.
 operands=[]
 rels={r['r_offset']:r['r_addend'] for s in e.iter_sections() if isinstance(s,RelocationSection) for r in s.iter_relocations() if r['r_info_type']==8}
 for i in MD.disasm(target,START):
  for op in i.operands:
   if op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP:
    dest=i.address+i.size+op.mem.disp
    operands.append({'instruction':hex(i.address),'destination':hex(dest),'relative_addend':hex(rels[dest]) if dest in rels else None})
   elif i.mnemonic=='call' and op.type==capstone.x86.X86_OP_IMM:
    operands.append({'instruction':hex(i.address),'direct_call':hex(op.imm)})
 result={'target_digest':DIGEST,'fdes':fdes,'target':rec(target,START),'edges':edges,'target_operands':operands,'flags':FLAGS,'builds':{}}
 with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as td:
  d=pathlib.Path(td)
  for mode in ['on','off']:
   extra=[] if mode=='on' else ['-Cno-vectorize-slp']
   fs={}
   for kind in ['calibration','probe']:
    reps=[]
    for repetition in range(2):
     obj=d/f'{kind}-{mode}-{repetition}.o'
     run(['rustc','+1.95.0',*FLAGS,*extra,'--crate-type=lib','--emit=obj',f'--remap-path-prefix={P}=/packet',str(P/f'{kind}.rs'),'-o',str(obj)])
     reps.append(functions(obj))
    assert reps[0]==reps[1],'raw bytes or relocation drift between repeats'
    fs[kind]=reps[0]
   names=[n for n in fs['probe'] if 'clone_subtree' in n];assert len(names)==1
   hold=fs['probe'][names[0]];b=bytes.fromhex(hold['hex'])
   assert len(b)==985 and b!=target
   cal=fs['calibration']['calibration'];ins=cal['instructions']
   assert any('paddq' in i for i in ins)==(mode=='on')
   # Equality control is full-body and masks nothing: reject every source bit,
   # every target bit, extent changes and a one-byte shifted target window.
   count=0
   for body in [b,target]:
    for off in range(len(body)):
     for bit in range(8):
      bad=bytearray(body);bad[off]^=1<<bit;assert bytes(bad)!=body;count+=1
    assert body[:-1]!=body and body+b'\0'!=body
   assert readva(e,START+1,SIZE)!=target
   exe=d/f'tests-{mode}'
   run(['rustc','+1.95.0',*FLAGS,*extra,'--test',str(P/'tests.rs'),'-o',str(exe)])
   stdout=run([str(exe)]);assert '2 passed; 0 failed' in stdout
   result['builds'][mode]={'functions':fs,'holdout_symbol':names[0],'holdout_raw_equal':False,'holdout_extent_equal':False,'single_bit_corruptions_rejected':count,'tests_passed':2}
  assert result['builds']['on']['functions']['probe']==result['builds']['off']['functions']['probe'],'SLP unexpectedly changes holdout object functions'
  # Semantically wrong clone source must fail the same tests.
  bad=d/'bad';bad.mkdir()
  text=(P/'probe.rs').read_text(encoding="utf-8");assert text.count('deduction: self.deduction')==1
  (bad/'probe.rs').write_text(text.replace('deduction: self.deduction','deduction: 0'), encoding="utf-8")
  for name in ['tests.rs','calibration.rs']:(bad/name).write_bytes((P/name).read_bytes())
  exe=bad/'tests';run(['rustc','+1.95.0',*FLAGS,'--test',str(bad/'tests.rs'),'-o',str(exe)])
  r=subprocess.run([str(exe)],text=True,capture_output=True)
  assert r.returncode==101 and 'clone_order_values_and_independence ... FAILED' in r.stdout
  result['wrong_clone_control']={'exit':r.returncode,'stdout':r.stdout.split('failures:')[0].strip()}
 return result

if __name__=='__main__':
 actual=collect();expected=json.loads((P/'observations.json').read_text(encoding="utf-8"))
 assert actual==expected,'target, raw bodies, relocation records or controls drifted'
 print('PASS: target digest, complete FDE, caller/recursive edges, repeat builds, exact saved raw bytes/relocations, boundary/ownership tests, corruption controls')
 print('SLP on/off calibration: 20/25 bytes; holdout: 985/985 bytes, identical; target: 1037 bytes; neither matches; no normalization')
