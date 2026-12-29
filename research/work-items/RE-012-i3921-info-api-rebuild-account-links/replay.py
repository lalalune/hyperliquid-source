#!/usr/bin/env python3
"""Static compiler-template relocation closure for three #115 response writers.
MIT. Never executes the captured node or a compiler probe.
"""
import argparse
import hashlib
import json
import struct
import re
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
import subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREVIOUS = ROOT / 'research/work-items/RE-007-alt-serde-visitor-links'
# Callsite specialization is explicit: the earlier K1/K2 census types are
# layout probes, not a source-complete implementation of these payload types.
BINDINGS = {
 223: {76:'node115-w20-serde-json-a-2ebfd30',122:'node115-w20-serde-json-a-2ebfd30',164:'node115-w20-serde-json-a-2ebfd30',205:'node115-w20-serde-json-a-2ebfd30',241:b'}agentAddress'},
 244: {77:'node115-alt-action-serialize-2ec25a0',108:b'szientryPxpositionValueunrealizedPnlreturnOnEquityliquidationPxmarginUsedmaxLeveragecumFundingspecialStatuses',123:'node115-w20-serde-json-a-2ebfd30',169:'node115-w20-serde-json-a-2ec2ac0',214:'node115-w20-serde-json-b-2ec4170',260:'node115-w20-serde-json-a-2ebfd30',306:'node115-w20-serde-json-a-2ebfd30',352:'node115-w20-serde-json-a-2ebfd30',398:'node115-w20-serde-json-b-2ec4170',440:'node115-w20-serde-json-a-2ebfd30',462:'node115-w20-serde-json-b-2f071e0',484:'node115-w20-serde-json-b-2f070e0',520:b'}descriptiondisp'},
 245: {77:'node115-w20-serde-json-a-2ec59e0',123:'node115-w20-serde-json-a-2ec59e0',169:'node115-w20-serde-json-a-2ebfd30',215:'node115-w20-serde-json-a-2ebfd30',237:'node115-w20-serde-json-b-2f15e40',260:b'timemeanbodylhvt',278:'node115-i3925-vaults-json-u64-entry-2ebf720',314:b'}agentAddress'},
}
def digest(b): return hashlib.sha256(b).hexdigest()
def source_bytes(w):
 s=w['source']; b=(ROOT/s['path']).read_bytes()
 if s.get('encoding')=='hex': b=bytes.fromhex(b.decode())
 return b[s['offset']:s['offset']+s.get('length',w['end']-w['start'])]
def rebuild_match(build, record):
 matches=[]
 for path in sorted(build.glob('x86_64-unknown-linux-gnu/release/deps/hl_node115_serialize_wave*_census-*.rcgu.o')):
  if path.name.endswith('.rcgu.o.rcgu.o'):continue
  with path.open('rb') as f:
   e=ELFFile(f); syms=e.get_section_by_name('.symtab')
   if not syms:continue
   for s in syms.iter_symbols():
    if s.name!=record['symbol']:continue
    assert s['st_size']==record['size']
    section=e.get_section(s['st_shndx']); blob=section.data()[s['st_value']:s['st_value']+s['st_size']]
    assert digest(blob)==record['source_body_sha256'], (s.name,digest(blob))
    relocs=[]
    for rs in e.iter_sections():
     if rs['sh_type']!='SHT_RELA' or rs['sh_info']!=s['st_shndx']:continue
     for rel in rs.iter_relocations():
      off=rel['r_offset']-s['st_value']
      if 0<=off<s['st_size']:relocs.append((off,rel['r_info_type'],rel['r_addend']))
    assert sorted(relocs)==sorted((r['offset'],r['kind'],r['addend']) for r in record['relocations'])
    matches.append({'object':path.name,'symbol':s.name,'sha256':digest(blob)})
 assert matches, 'compiler symbol not found: '+record['symbol']
 return matches

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--build-dir',type=Path,required=True);ap.add_argument('--output',type=Path,required=True);args=ap.parse_args()
 args.output.mkdir(parents=True,exist_ok=True)
 for name,expected in json.loads((HERE/'inputs.json').read_text(encoding="utf-8")).items():
  assert digest((ROOT/name).read_bytes())==expected,name
 target=ROOT/'artifacts/node/115/hl-node'; raw=target.read_bytes();assert digest(raw)==SHA
 with target.open('rb') as f:
  e=ELFFile(f); segments=[dict(s.header) for s in e.iter_segments() if s['p_type']=='PT_LOAD']; ro=e.get_section_by_name('.rodata'); rodata=ro.data(); roaddr=ro['sh_addr']
 def read(a,n):
  s=next(s for s in segments if s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz'])
  off=s['p_offset']+a-s['p_vaddr'];return raw[off:off+n]
 windows={}
 for p in sorted((ROOT/'research/byte-windows').glob('*.json')):
  d=json.loads(p.read_text(encoding="utf-8"))
  for w in d.get('windows',[]): windows[w['id']]=w
 prev=json.loads((PREVIOUS/'comparison.json').read_text(encoding="utf-8"))['records']; old=(PREVIOUS/'placed.bin').read_bytes()
 # Freeze bindings using registry identities and unique read-only strings.
 # Measured body bytes are only consumed below, after this resolution.
 destinations={}; helper_proof={}
 for idx,bindings in BINDINGS.items():
  destinations[idx]={}
  for off,key in bindings.items():
   if isinstance(key,bytes):
    pos=rodata.find(key);assert pos>=0 and rodata.find(key,pos+1)<0,repr(key)
    dst=roaddr+pos; why={'anchor':key.decode(),'va':hex(dst)}
   else:
    w=windows[key]; dst=w['start']; b=source_bytes(w); original=read(dst,w['end']-dst)
    assert digest(b)==w['source']['body_sha256']
    assert digest(original)==w['target_body_sha256']
    # Some prior helpers retain relocation masks. Record them; do not
    # silently upgrade them to whole-helper identity.
    helper_proof[key]={'start':hex(dst),'end':hex(w['end']),'evidence':w['evidence'],'source_sha256':digest(b),'target_sha256':digest(original),'raw_equal':b==original}
    why={'registry_id':key,'va':hex(dst)}
   destinations[idx][off]=(dst,why)
 frames=subprocess.check_output(['readelf','--debug-dump=frames',str(target)],text=True)
 fdes={int(a,16):int(b,16) for a,b in re.findall(r'FDE.*pc=([0-9a-f]+)\.\.([0-9a-f]+)',frames)}
 selected_frames=[line for line in frames.splitlines() if any(f'pc={prev[i]["start"]:016x}..' in line for i in BINDINGS)]
 assert len(selected_frames)==3
 observations=selected_frames+['', 'ELF VAs; .text file offsets = VA - 0x1000. Only control transfers and field-address LEAs follow.']
 decoder=Cs(CS_ARCH_X86,CS_MODE_64)
 for caller,destination in [(0x2ec59e0,0x2f13cb0),(0x2ec9e60,0x2f06b30),(0x2efa180,0x2f13fb0)]:
  hits=[i for i in decoder.disasm(read(caller,fdes[caller]-caller),caller) if i.mnemonic in ('call','jmp') and i.op_str==hex(destination)]
  assert hits,(hex(caller),hex(destination))
  observations.append(f'Caller FDE {caller:#x}..{fdes[caller]:#x}')
  observations.extend(f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in hits)
 records=[]; output=bytearray()
 for idx in BINDINGS:
  r=prev[idx]; start=r['start']; size=r['end']-start
  wave=3 if idx==223 else 4
  base=ROOT/f'research/work-items/RE-001-node115-first-party-serialize-wave{wave}-census'
  census=json.loads((base/'records.json').read_text(encoding="utf-8")); cr=next(x for x in census['records'] if x['start']==start)
  built=rebuild_match(args.build_dir,cr)
  original_unlinked=(base/'bodies.bin').read_bytes()[cr['source_offset']:cr['source_offset']+size]
  assert digest(original_unlinked)==cr['source_body_sha256']
  candidate=bytearray(old[r['source_offset']:r['source_offset']+size]);assert digest(candidate)==r['source_body_sha256']
  # Reproduce all inherited placements from the original compiler body.
  inherited=bytearray(original_unlinked)
  for p in r['placed']: struct.pack_into('<i',inherited,p['offset'],p['destination']-(start+p['offset']+4))
  assert inherited==candidate
  assert set(destinations[idx])=={x['offset'] for x in r['relocations']}
  fields=[]
  for x in r['relocations']:
   assert x['width']==4 and x['kind'] in (2,4) and x['addend']==-4
   off=x['offset'];dst,why=destinations[idx][off]
   struct.pack_into('<i',candidate,off,dst-(start+off+4))
   fields.append({'offset':off,'kind':x['kind'],'addend':-4,**why})
  assert fdes[start]==r['end']
  original=read(start,size);assert digest(original)==cr['target_body_sha256']
  decoded=list(decoder.disasm(original,start)); assert sum(i.size for i in decoded)==size
  boundaries={i.address for i in decoded}
  for ins in decoded:
   if ins.mnemonic.startswith('j') and ins.op_str.startswith('0x'):
    dest=int(ins.op_str,16)
    if start<=dest<r['end']:assert dest in boundaries
   if ins.mnemonic.startswith(('call','j','ret')) or (ins.mnemonic=='lea' and ('rbx' in ins.op_str or 'rip' in ins.op_str)):
    observations.append(f'{ins.address:#x}: {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}')
  diffs=[i for i,(a,b) in enumerate(zip(candidate,original)) if a!=b]
  assert not diffs,(hex(start),diffs)
  # Every original and new relocation, every byte, and shifted boundaries
  # must affect full-body comparison. No masks are accepted.
  allfields=cr['relocations']; control_diffs=[]
  for x in allfields:
   bad=bytearray(candidate);o=x['offset'];v=struct.unpack_from('<i',bad,o)[0];struct.pack_into('<i',bad,o,v+8)
   n=sum(a!=b for a,b in zip(bad,original));assert n;control_diffs.append(n)
  for i in range(size):
   bad=bytearray(candidate);bad[i]^=1;assert bad!=original
  assert read(start-1,size)!=candidate and read(start+1,size)!=candidate
  records.append({'id':r['id'],'start':hex(start),'end':hex(r['end']),'length':size,'source_wave':wave,'compiler_matches':built,'unlinked_sha256':digest(original_unlinked),'previous_sha256':digest(inherited),'target_sha256':digest(original),'linked_sha256':digest(candidate),'raw_equal_bytes_before':sum(a==b for a,b in zip(inherited,original)),'raw_equal_bytes_after':size,'new_bindings':fields,'inherited_bindings':r['placed'],'controls':{'relocation_plus_8_differences':control_diffs,'byte_flips_rejected':size,'shifted_boundaries_rejected':2},'offset':len(output)})
  output.extend(candidate)
 result={'task':'RE-012 #3921','component':'info-api','target_sha256':SHA,'comparison':'complete FDE compiler-template code, callsite specialization; not a complete typed source build','normalization_masks':[],'records':records,'helpers':helper_proof,'total_bytes':len(output),'new_relocations':sum(len(r['new_bindings']) for r in records)}
 (args.output/'observations.txt').write_text('\n'.join(line.rstrip() for line in observations)+'\n', encoding="utf-8")
 (args.output/'comparison.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(args.output/'linked.bin').write_bytes(output)
 print(json.dumps({'bytes':len(output),'new_relocations':result['new_relocations'],'full_bodies':len(records),'raw_equal':True,'helper_raw_equal':sum(h['raw_equal'] for h in helper_proof.values()),'helpers':len(helper_proof)}))
if __name__=='__main__':main()
