#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
from pathlib import Path
import json,struct,hashlib,subprocess
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
ROOT=next(p for p in P.parents if (p/'artifacts/node/115/hl-node').is_file())
sha=lambda b:hashlib.sha256(b).hexdigest()
with (ROOT/'artifacts/node/115/hl-node').open('rb') as f:
 raw=f.read();f.seek(0);e=ELFFile(f)
 sections=[(s['sh_addr'],s.data()) for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS']
 def at(a,n):
  for b,d in sections:
   if b<=a and a+n<=b+len(d):return d[a-b:a-b+n]
  raise AssertionError(hex(a))
 ranges=[('conversion',0x2f173b0,549),('dispatcher',0x2975ca3,250),('request_slot',0x600120,4),('request_name',0x643ace0,16),('followup_vtable_load',0x2969c13,11),('followup_poll',0x29699de,19),('inner_vtable_load',0x297e8b7,32),('locked_wrapper_call',0x2979ece,22),('conversion_wrapper_call',0x29c7eb4,11),('call_conversion_a',0x2a3d21c,32),('call_conversion_b',0x2a3d3a4,31)]
 rel=e.get_section_by_name('.rela.dyn');wanted={0x643ace0,0x64431c8,0x64428d8,0x64e7070,0x64e8be0,0x64df480,0x64df508,0x64df498,0x64df4a0}
 rels=[]
 for i,r in enumerate(rel.iter_relocations()):
  if r['r_offset'] in wanted:
   rels.append(dict(slot=hex(r['r_offset']),target=hex(r['r_addend']),type=r['r_info_type'],info=r['r_info']))
   ranges.append((f'reloc_{r["r_offset"]:x}',rel['sh_addr']+24*i,24))
   if r['r_offset']==0x643ace0:ranges.append(('query_literal',r['r_addend'],14))
 fdes={};h=e.get_section_by_name('.eh_frame_hdr');hd=h.data()
 for i in range(struct.unpack_from('<I',hd,8)[0]):
  a,v=struct.unpack_from('<ii',hd,12+8*i);a+=h['sh_addr'];v+=h['sh_addr']
  if a in (0x2f173b0,0x29698d0,0x297e840,0x2979e70,0x29c7e40,0x2a3ceb0,0x469b1d0):
   r=at(v,16);assert v+8+struct.unpack_from('<i',r,8)[0]==a
   fdes[hex(a)]=dict(size=struct.unpack_from('<I',r,12)[0],fde_va=hex(v),fde_prefix_hex=r.hex(),header_va=hex(h['sh_addr']+12+8*i),header_hex=hd[12+8*i:20+8*i].hex())
 records=[dict(name=n,va=hex(a),size=l,hex=at(a,l).hex(),sha256=sha(at(a,l))) for n,a,l in ranges]
 out=dict(target_sha256=sha(raw),base_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),coordinator_commit=subprocess.check_output(['git','rev-parse','refs/remotes/coordinator/w13'],cwd=ROOT,text=True).strip(),ranges=records,fdes=fdes,relocations=rels)
 P.joinpath('evidence.json').write_text(json.dumps(out,indent=2, sort_keys=True)+'\n')
 P.joinpath('target.asm').write_text(subprocess.check_output(['objdump','-d','-Mintel','--start-address=0x2f173b0','--stop-address=0x2f175d5',str(ROOT/'artifacts/node/115/hl-node')],text=True).replace(str(ROOT)+'/',''))
P.joinpath('target.asm').write_text('\n'.join(line.rstrip() for line in P.joinpath('target.asm').read_text().splitlines())+'\n')
# Duplicate audit is contextual, not a mutable input dependency of replay.
j=json.loads((ROOT/'research/byte-windows.json').read_text());w=list(j['windows'])
for p in j['shards']:w+=json.loads((ROOT/(p if isinstance(p,str) else p['path'])).read_text())['windows']
hits=[x['id'] for x in w if x['start']<0x2f175d5 and x['end']>0x2f173b0]
assert not hits
P.joinpath('duplicate-check.json').write_text(json.dumps(dict(base=out['base_commit'],coordinator=out['coordinator_commit'],registered_overlaps=hits,existing_reference='RE-015-node115-info-api-identity-batch-5 README: detail layout only; function not reconstructed',prior_worker_targets=['0x2f19330','0x2f162c0'],reserved_excluded=['0x3eca790','margin_tiers.rs']),indent=2, sort_keys=True)+'\n')
print('Captured 549-byte FDE and focused ownership records; no registered overlap')
