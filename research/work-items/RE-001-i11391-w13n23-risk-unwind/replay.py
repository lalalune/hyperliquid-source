#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static #115 inspection and independently authored Rust tests; no target execution."""
import hashlib, io, json, pathlib, subprocess, tempfile
import capstone, elftools
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
P=pathlib.Path(__file__).resolve().parent
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FLAGS=['--crate-name=risk_probe','--crate-type=lib','--edition=2021','--emit=obj','-Copt-level=3','-Coverflow-checks=yes','-Ccodegen-units=1','-Ctarget-cpu=x86-64']
sha=lambda b:hashlib.sha256(b).hexdigest()
md=Cs(CS_ARCH_X86,CS_MODE_64)
def insns(b,a): return [{'va':hex(i.address),'hex':i.bytes.hex(),'op':i.mnemonic+' '+i.op_str} for i in md.disasm(b,a)]
def raw(e,a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
   return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 raise AssertionError(hex(a))
def lsda_table(b):
 assert b[:3]==bytes.fromhex('ffff01')
 i=3
 def uleb():
  nonlocal i
  v=0;shift=0
  while True:
   c=b[i];i+=1;v|=(c&127)<<shift
   if c<128:return v
   shift+=7; assert shift<64
 n=uleb();end=i+n;rows=[]
 while i<end: rows.append([uleb() for _ in range(4)])
 assert i==end
 return rows,end
def object_record(path):
 e=ELFFile(io.BytesIO(path.read_bytes())); out={}
 for s in e.iter_sections():
  if not s.name.startswith('.text.') or not s['sh_size']:continue
  rel=e.get_section_by_name('.rela'+s.name);rs=[]
  if rel:
   syms=e.get_section(rel['sh_link'])
   for r in rel.iter_relocations():rs.append({'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':syms.get_symbol(r['r_info_sym']).name})
  b=s.data()
  out[s.name]={'hex':b.hex(),'sha256':sha(b),'length':len(b),'relocations':rs,'instructions':insns(b,0)}
 return out

def measure():
 root=next(x for x in P.parents if (x/'artifacts/node/115/hl-node').is_file())
 data=(root/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==DIGEST
 e=ELFFile(io.BytesIO(data)); entries=e.get_dwarf_info().EH_CFI_entries()
 f=next(x for x in entries if isinstance(x,FDE) and x['initial_location']==0x3896d80)
 assert f['address_range']==315 and f.lsda_pointer==0x2cdc24
 target=raw(e,0x3896d80,315); lsda=raw(e,f.lsda_pointer,15)
 sites,size=lsda_table(lsda);assert size==15 and sites==[[113,30,236,0],[143,172,0,0]]
 decoded=list(md.disasm(target,0x3896d80));assert sum(i.size for i in decoded)==315
 calls=[(i.address,i.op_str) for i in decoded if i.mnemonic=='call']
 assert (0x3896dfb,'0x3db1790') in calls and (0x3896e0a,'0x3cc5bd0') in calls
 assert (0x3896e7e,'0x63f0a50') in calls and (0x3896eb6,'0x63f0a50') in calls
 # Independently resolve the PLT slot to the dynamic symbol, not objdump's nearest label.
 plt=raw(e,0x63f0a50,6);assert plt[:2]==b'\xff\x25'
 slot=0x63f0a56+int.from_bytes(plt[2:],'little',signed=True)
 rel=e.get_section_by_name('.rela.plt');symtab=e.get_section(rel['sh_link'])
 sym=next(symtab.get_symbol(r['r_info_sym']).name for r in rel.iter_relocations() if r['r_offset']==slot)
 assert sym=='_Unwind_Resume'
 # Ownership edge from known margin reader, bound to actual RELATIVE relocation.
 rels=list(e.get_section_by_name('.rela.dyn').iter_relocations())
 assert any(r['r_offset']==0x64e4ce8 and r['r_info_type']==8 and r['r_addend']==0x3896d80 for r in rels)
 reader=raw(e,0x38b66b4,6)
 assert reader[:2]==b'\xff\x15' and 0x38b66ba+int.from_bytes(reader[2:],'little',signed=True)==0x64e4ce8
 result={'target_sha256':DIGEST,'target':{'start':'0x3896d80','end':'0x3896ebb','length':315,'hex':target.hex(),'sha256':sha(target),'instructions':insns(target,0x3896d80)},'lsda':{'va':hex(f.lsda_pointer),'hex':lsda.hex(),'call_sites':sites,'landing_pad':'0x3896e6c'},'ownership_edge':{'reader_call_va':'0x38b66b4','hex':reader.hex(),'slot':'0x64e4ce8','destination':'0x3896d80'},'resume':{'plt':'0x63f0a50','hex':plt.hex(),'slot':hex(slot),'symbol':sym},'flags':FLAGS,'builds':{}}
 with tempfile.TemporaryDirectory(prefix='paired-',dir=P) as td:
  t=pathlib.Path(td)
  for mode in ['unwind','abort']:
   pair=[]
   for repetition in range(2):
    out=t/f'{mode}-{repetition}.o'
    subprocess.run(['rustc','+1.95.0',*FLAGS,'-Cpanic='+mode,str(P/'probe.rs'),'-o',str(out)],check=True)
    pair.append(object_record(out))
   assert pair[0]==pair[1]
   sections=pair[0]
   for name in ['calibration','convert']:
    rs=sections['.text.'+name]['relocations']
    assert any(r['symbol']=='_Unwind_Resume' for r in rs)==(mode=='unwind')
   b=bytes.fromhex(sections['.text.convert']['hex'])
   result['builds'][mode]={'sections':sections,'repeated_equal':True,'raw_equal':b==target,'extent_equal':len(b)==len(target),'masks':[]}
   assert b!=target
  subprocess.run(['rustc','+1.95.0','--edition=2021','--test','-Copt-level=3','-Coverflow-checks=yes',str(P/'tests.rs'),'-o',str(t/'tests')],check=True)
  subprocess.run([str(t/'tests'),'--test-threads=1'],check=True)
  bad=(P/'probe.rs').read_text(encoding="utf-8").replace('Stored {name:input.name,map,metadata:input.metadata}','std::mem::forget(input.tiers); Stored {name:input.name,map,metadata:input.metadata}')
  assert bad!=(P/'probe.rs').read_text(encoding="utf-8")
  (t/'probe.rs').write_text(bad, encoding="utf-8");(t/'tests.rs').write_text((P/'tests.rs').read_text(encoding="utf-8"), encoding="utf-8")
  subprocess.run(['rustc','+1.95.0','--edition=2021','--test','-Copt-level=3',str(t/'tests.rs'),'-o',str(t/'bad')],check=True)
  neg=subprocess.run([str(t/'bad'),'--test-threads=1'],capture_output=True,text=True)
  assert neg.returncode!=0 and 'FAILED' in neg.stdout
  result['semantic_negative']={'mutation':'forget input tiers on successful return','exit_code':neg.returncode,'stdout':neg.stdout.split('failures:')[0].strip(),'rejected':True}
 # Controls exercise the actual LSDA discriminator without relying on artifact hash failure.
 def has_cleanup(b):
  try:return lsda_table(b)[0]==sites
  except (AssertionError,IndexError):return False
 mutations=[]
 for i in range(len(lsda)):
  for bit in range(8):
   b=bytearray(lsda);b[i]^=1<<bit
   assert not has_cleanup(bytes(b));mutations.append((i,bit))
 # Complete-body comparator, including extent, is strict and has a positive self-control.
 assert target==target
 for i in range(len(target)):
  b=bytearray(target);b[i]^=1;assert bytes(b)!=target
 assert target[:-1]!=target and target+b'\x90'!=target
 result['controls']={'lsda_single_bit_rejections':len(mutations),'body_byte_mutations_rejected':len(target),'truncation_and_extension_rejected':True,'target_self_equal':True}
 result['tools']={'rustc':subprocess.check_output(['rustc','+1.95.0','-vV'],text=True),'python':subprocess.check_output(['python3','--version'],text=True).strip(),'capstone':capstone.__version__,'pyelftools':elftools.__version__}
 return result

if __name__=='__main__':
 actual=measure();expected=json.loads((P/'observations.json').read_text(encoding="utf-8"));assert actual==expected,'recorded observation drift'
 for mode,b in actual['builds'].items():print(mode,'convert length',b['sections']['.text.convert']['length'],'raw equal',b['raw_equal'],'extent equal',b['extent_equal'])
 print(json.dumps(actual['controls'],sort_keys=True))
 print('PASS: paired build, LSDA/PLT/ownership edges, boundary cleanup tests and corruption controls; no complete function match')
