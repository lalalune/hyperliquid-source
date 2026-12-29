#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline evidence extraction; reads the authenticated ELF, never executes it."""
import bisect, hashlib, json, re, struct, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
from io import BytesIO
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def collect():
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
 assert hashlib.sha256(data).hexdigest()==SHA
 secs=sections(data)
 def read(va,n):
  for s in secs:
   if s['type']!=8 and s['address']<=va and va+n<=s['address']+s['size']:
    off=s['offset']+va-s['address']; return data[off:off+n]
  raise ValueError(hex(va))
 cies,fdes=eh_frame_records(data,secs)

 return data,secs,read,cies,fdes

def check_helper(raw):
 md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
 rows={a:(m,o) for a,n,m,o in md.disasm_lite(raw,0x55bd0d0)}
 required={0x55bd0ed:('movdqu','xmm1, xmmword ptr [rdx]'),
  0x55bd0f1:('movd','xmm2, dword ptr [rdx + 0x10]'),
  0x55bd106:('cmp','eax, 0xffff'),0x55bd10b:('je','0x55bd138'),
  0x55bd125:('mov','ecx, 4'),0x55bd12a:('call','0x55cfa30'),
  0x55bd12f:('cmp','word ptr [rsp + 0x20], 0x1a2'),
  0x55bd136:('jne','0x55bd146'),0x55bd138:('mov','word ptr [rbx], 0x1a2')}
 assert len(raw)==192 and all(rows.get(a)==v for a,v in required.items()),'helper semantic anchors differ'

def measure():
 data,secs,read,cies,fdes=collect()
 reloc={}; symbols={}
 elf=ELFFile(BytesIO(data))
 for sec in elf.iter_sections():
  if sec['sh_type']!='SHT_RELA':continue
  symtab=elf.get_section(sec['sh_link'])
  for r in sec.iter_relocations():
   a=r['r_offset']
   if r['r_info_type']==8:reloc[a]=r['r_addend']
   elif r['r_info_sym']: symbols[a]=symtab.get_symbol(r['r_info_sym']).name
 def ptr(a):return reloc.get(a,struct.unpack('<Q',read(a,8))[0])
 fdes.sort(key=lambda x:x['start']); starts=[f['start'] for f in fdes]
 def owner(a):
  i=bisect.bisect_right(starts,a)-1
  return fdes[i] if i>=0 and a<fdes[i]['end'] else None
 md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
 def decode(a):
  f=owner(a); assert f and f['start']==a
  ins=list(md.disasm(read(a,f['end']-a),a))
  assert sum(i.size for i in ins)==f['end']-a
  return ins
 targets=[0x55aca20,0x55b2720,0x52562e0,0x55bd0d0]
 result={'sha256':SHA,'fde_count':len(fdes),'functions':{}}
 for a in targets:
  f=owner(a); ins=decode(a); calls=[]; refs=[]; paths=[]
  for i in ins:
   row={'site':hex(i.address),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str}
   if i.mnemonic=='call':
    c=dict(row)
    if i.operands[0].type==X86_OP_IMM: c['target']=hex(i.operands[0].imm)
    elif i.operands[0].type==X86_OP_MEM and i.operands[0].mem.base==X86_REG_RIP:
     slot=i.address+i.size+i.operands[0].mem.disp
     c['slot']=hex(slot); c['target']=hex(ptr(slot)); c['symbol']=symbols.get(slot); c['raw_slot_bytes']=read(slot,8).hex(); c['relative_addend']=hex(reloc[slot]) if slot in reloc else None
    calls.append(c)
   for o in i.operands:
    if o.type!=X86_OP_MEM or o.mem.base!=X86_REG_RIP: continue
    dest=i.address+i.size+o.mem.disp
    r=dict(row,target=hex(dest)); refs.append(r)
    for loc in [dest,ptr(dest)]:
     try:
      p=ptr(loc); n,line,col=struct.unpack('<QII',read(loc+8,16))
      if 4<=n<=250 and 0<line<100000 and 0<col<10000:
       path=read(p,n).decode('utf-8')
       if path.endswith('.rs') or path.endswith('.cc'):
        paths.append(dict(r,location=hex(loc),path=path,line=line,column=col,location_bytes=read(loc,24).hex(),path_pointer=hex(p)))
     except (ValueError,UnicodeDecodeError): pass
  result['functions'][hex(a)]={'fde':{k:hex(v) if isinstance(v,int) else v for k,v in f.items()},
    'size':f['end']-a,'body_sha256':hashlib.sha256(read(a,f['end']-a)).hexdigest(),
    'instructions':len(ins),'calls':calls,'rip_references':refs,'locations':paths}
 text=next(s for s in secs if s['name']=='.text'); buf=read(text['address'],text['size'])
 callers=[]; cache={}
 for m in re.finditer(b'[\xe8\xe9]',buf):
  off=m.start()
  if off+5>len(buf):continue
  site=text['address']+off; dest=site+5+struct.unpack_from('<i',buf,off+1)[0]
  if dest not in targets:continue
  f=owner(site)
  if not f:continue
  start=f['start']
  if start not in cache:cache[start]={i.address:i for i in decode(start)}
  i=cache[start].get(site)
  if i and i.mnemonic in ('call','jmp') and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==dest:
   callers.append({'site':hex(site),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str,'target':hex(dest),'owner':hex(start),'owner_end':hex(f['end'])})
 result['callers']=callers
 result['relative_pointer_references']=[{'slot':hex(a),'target':hex(v)} for a,v in sorted(reloc.items()) if v in targets]
 result['address_leas']=[]
 for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]',buf):
  off=m.start()
  if off+7>len(buf):continue
  site=text['address']+off; dest=site+7+struct.unpack_from('<i',buf,off+3)[0]
  if dest not in targets:continue
  f=owner(site)
  result['address_leas'].append({'site':hex(site),'target':hex(dest),'fde':hex(f['start']) if f else None})
 result['raw_pointer_references']=[]
 for sec in secs:
  if sec['type']==8 or not sec['flags']&2 or sec['flags']&4:continue
  raw=read(sec['address'],sec['size'])
  for target in targets:
   for m in re.finditer(re.escape(struct.pack('<Q',target)),raw):
    result['raw_pointer_references'].append({'site':hex(sec['address']+m.start()),'target':hex(target),'section':sec['name']})
 result['anchors']=[]
 selected=[0x55aca50,0x55aca59,0x55aca60,0x55aca6c,0x55acd8b,
           0x525630c,0x52563ad,0x52563be,0x55afdf2,0x55afe15,
           0x55b1b35,0x55b1b41,0x55b1b49,0x55b1b55,
           0x28c2852,0x28c2859,0x28c286a,0x28c2872]
 for site in selected:
  f=owner(site)
  if f['start'] not in cache:cache[f['start']]={i.address:i for i in decode(f['start'])}
  i=cache[f['start']][site]
  result['anchors'].append({'site':hex(site),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str,'fde_start':hex(f['start'])})
 result['strings']=[{'va':hex(a),'text':read(a,n).decode()} for a,n in [(0x455470,15),(0x5fef01,15)]]
 result['helper_disassembly']=[{'site':hex(i.address),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str} for i in decode(0x55bd0d0)]
 raw_helper=read(0x55bd0d0,192)
 check_helper(raw_helper)
 controls=[]
 for label,offset,value in [('zero-branch-inversion',0x3b,0x75),('mode-change',0x56,3)]:
  damaged=bytearray(raw_helper); damaged[offset]=value
  try:check_helper(damaged)
  except AssertionError:controls.append(label)
  else:raise AssertionError('corrupted helper accepted')
 try:check_helper(raw_helper+b'\xcc')
 except AssertionError:controls.append('extent-overrun')
 else:raise AssertionError('overlong helper accepted')
 result['negative_controls_rejected']=controls
 result['boundary_controls']={'interior_is_not_fde_start':owner(0x55aca21)['start']!=0x55aca21,
   'dispatcher_after_end_bytes':read(0x55b271b,5).hex(),
   'helper_end_next_fde':hex(owner(0x55bd190)['start'])}
 assert result['boundary_controls']=={'interior_is_not_fde_start':True,'dispatcher_after_end_bytes':'cccccccccc','helper_end_next_fde':'0x55bd190'}
 assert owner(0x55aca20)['end']==0x55b271b and owner(0x55bd0d0)['end']==0x55bd190
 assert [(c['site'],c.get('target')) for c in result['functions']['0x55bd0d0']['calls']]==[('0x55bd12a','0x55cfa30')]
 # Preserve full outgoing call census for the assigned function; summarize the twin.
 for a in ('0x55b2720','0x52562e0'):
  row=result['functions'][a]
  row['call_count']=len(row['calls'])
  del row['rip_references']
  if a=='0x55b2720':del row['calls']

 result['tables']={hex(t):[hex(t+struct.unpack('<i',read(t+4*k,4))[0]) for k in range(18)] for t in (0x926c08,0x92729c,0x9270a8)}
 assert [int(v,16)-0x55aca20 for v in result['tables']['0x926c08']]==[int(v,16)-0x55b2720 for v in result['tables']['0x92729c']]
 return result
if __name__=='__main__':
 import argparse
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--write',action='store_true',help='regenerate packet measurements')
 args=parser.parse_args()
 result=measure()
 p=Path(__file__).resolve().parent/'measurements.json'
 if args.write:p.write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
 else:assert result==json.loads(p.read_text(encoding="utf-8")),'Evidence differs; inspect input and analysis versions'
 print('PASS: authenticated ELF; FDEs; full primary call census; callers; locations; tables; helper; boundary controls')
 print('No captured binary execution. No byte normalization or implementation comparison.')
