#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target comparison; executes only independently compiled Rust tests."""
from pathlib import Path
import hashlib, json, struct, subprocess, tempfile, io, sys
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START=0x5bdb6d0; END=0x5bdb723
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args):return subprocess.check_output(list(map(str,args)),cwd=ROOT,text=True,stderr=subprocess.STDOUT)
def section_bytes(elf,address,length):
 for s in elf.iter_sections():
  if s['sh_addr']<=address and address+length<=s['sh_addr']+s['sh_size'] and s['sh_type']!='SHT_NOBITS':
   return s.data()[address-s['sh_addr']:address-s['sh_addr']+length]
 raise AssertionError('unmapped address')
def registry():
 x=json.loads((ROOT/'research/byte-windows.json').read_text(encoding="utf-8")); ws=list(x['windows'])
 for p in x['shards']:
  d=json.loads((ROOT/p).read_text(encoding="utf-8"));ws.extend(d['windows'] if isinstance(d,dict) else d)
 return ws
raw=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(raw)==DIGEST
elf=ELFFile(io.BytesIO(raw));target=section_bytes(elf,START,END-START)
ws=registry();assert not any(w['start']<END and w['end']>START for w in ws),'adapter registered since snapshot; review overlap'
helpers=[]
for address in [0x167d430,0x167e9d0]:
 w=next(w for w in ws if w['start']==address);s=w['source'];b=(ROOT/s['path']).read_bytes()[s['offset']:s['offset']+s['length']]
 assert sha(b)==s['body_sha256']==w['target_body_sha256']
 assert b==section_bytes(elf,address,w['end']-address)
 helpers.append({'address':hex(address),'label':w['label'],'bytes':len(b),'sha256':sha(b),'evidence':w['evidence']})
rela=[r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64dfa00]
assert len(rela)==1 and rela[0]['r_info_type']==8 and rela[0]['r_addend']==0x167e9d0
with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as td:
 td=Path(td);objects=[]
 flags=['rustc','+1.95.0','--edition=2021','--crate-type','lib','--emit=obj','-C','codegen-units=1','-C','opt-level=3','-C','panic=abort','-C','force-unwind-tables=yes']
 for i in range(2):
  obj=td/f'probe{i}.o';run(flags+[P/'probe.rs','-o',obj]);objects.append(obj)
 assert objects[0].read_bytes()==objects[1].read_bytes()
 objdata=objects[0].read_bytes();oe=ELFFile(io.BytesIO(objdata));body=oe.get_section_by_name('.text.recovered').data()
 rs=oe.get_section_by_name('.rela.text.recovered');sym=oe.get_section(rs['sh_link']);rr=list(rs.iter_relocations())
 assert [(r['r_offset'],r['r_info_type'],r['r_addend']) for r in rr]==[(0x25,4,-4),(0x47,9,-4)]
 names=[]
 for r in rr:
  symbol=sym.get_symbol(r['r_info_sym']); names.append(symbol.name or oe.get_section(symbol['st_shndx']).name)
 assert 'decimal_digits' in names[0] and 'pad_integral' in names[1]
 placed=bytearray(body)
 for offset,destination in [(0x25,0x167d430),(0x47,0x64dfa00)]:
  struct.pack_into('<i',placed,offset,destination-(START+offset+4))
 assert len(body)==83 and bytes(placed)==target
 rejected=0
 for i in range(len(placed)):
  bad=bytearray(placed);bad[i]^=1;assert bytes(bad)!=target;rejected+=1
 cfi=run(['python3',ROOT/'tools/unwind_compare_115.py',objects[0],'recovered',hex(START)])
 assert 'result equal' in cfi
 # Change the FDE CFA program, leaving executable bytes intact.
 eh=oe.get_section_by_name('.eh_frame');bad=bytearray(objdata)
 # Alter CIE initial CFA stack offset from 8 to 16, located by DW_CFA_def_cfa rsp,8.
 sequence=b'\x0c\x07\x08';off=eh.data().index(sequence)
 bad[eh['sh_offset']+off+2]=16;mut=td/'bad-cfi.o';mut.write_bytes(bad)
 badrun=subprocess.run(['python3',str(ROOT/'tools/unwind_compare_115.py'),str(mut),'recovered',hex(START)],cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
 badcfi=badrun.stdout
 assert badrun.returncode==1
 assert 'result equal' not in badcfi
 exe=td/'tests';run(['rustc','+1.95.0','--edition=2021','-C','opt-level=3',P/'tests.rs','-o',exe]);tests=run([exe])
 report={'target_sha256':DIGEST,'address':hex(START),'end':hex(END),'target_body_sha256':sha(target),'source_body_sha256':sha(body),'body_length':len(body),'placed_body_sha256':sha(placed),'raw_equal_before_placement':sum(a==b for a,b in zip(body,target)),'full_equal_after_two_declared_relocations':True,'two_object_builds_identical':True,'relocations':[{'offset':hex(r['r_offset']),'type':r['r_info_type'],'symbol':n} for r,n in zip(rr,names)],'helpers':helpers,'body_single_byte_controls_rejected':rejected,'cfi':cfi,'cfi_corruption':badcfi,'tests':tests,'compiler':run(['rustc','+1.95.0','-vV']),'objdump':run(['objdump','--version']).splitlines()[0]}
 assert (P/'observations.json').read_text(encoding="utf-8")==json.dumps(report,indent=2)+'\n'
 assert (P/'target.asm').read_text(encoding="utf-8")==run(['objdump','-d',f'--start-address={START}',f'--stop-address={END}','artifacts/node/115/hl-node'])
 assert (P/'source.asm').read_text(encoding="utf-8")==run(['objdump','-dr','--section=.text.recovered',objects[0]]).replace(str(objects[0]),'probe.o')
 print(json.dumps(report,indent=2))
