"""Offline, whole-function compiler comparison; never execute the captured ELF."""
from pathlib import Path
import hashlib, io, json, shutil, struct, subprocess, sys
import capstone, elftools
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
OUT=ROOT/'work/history-collector-replay'
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x2376960,0x2376ca2
FLAGS=['rustc','+1.95.0','--edition=2024','--emit=obj','-Copt-level=3',
       '-Coverflow-checks=yes','-Ccodegen-units=8','-Clto=thin','-Awarnings']
sha=lambda b:hashlib.sha256(b).hexdigest()

def run(args,ok=True):
 p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,cwd=ROOT)
 if ok and p.returncode: raise RuntimeError(p.stdout)
 return p

def units(directory):
 result=[]
 for path in sorted(directory.glob('*.o')):
  with path.open('rb') as f:
   e=ELFFile(f); sy=e.get_section_by_name('.symtab')
   for symbol in sy.iter_symbols():
    if symbol['st_info']['type']!='STT_FUNC' or not symbol['st_size'] or not isinstance(symbol['st_shndx'],int): continue
    section=e.get_section(symbol['st_shndx']); base=symbol['st_value']; size=symbol['st_size']
    body=section.data()[base:base+size]; fields=[]
    for r in e.iter_sections():
     if r['sh_type']!='SHT_RELA' or r['sh_info']!=symbol['st_shndx']:continue
     names=e.get_section(r['sh_link'])
     for x in r.iter_relocations():
      if base<=x['r_offset']<base+size:
       fields.append(dict(offset=x['r_offset']-base,type=x['r_info_type'],addend=x['r_addend'],symbol=names.get_symbol(x['r_info_sym']).name))
    result.append(dict(symbol=symbol.name,body=body,fields=sorted(fields,key=lambda r:r['offset'])))
 return result

def build(name,change=None):
 out=OUT/name;out.mkdir(parents=True,exist_ok=True)
 for file in ['probe.rs','history.rs','alloc.rs','cases.rs']:
  s=(HERE/file).read_text(encoding="utf-8")
  if change:s=change(file,s)
  (out/file).write_text(s, encoding="utf-8")
 p=run([*FLAGS,str(out/'probe.rs'),'--out-dir',str(out)])
 (out/'build.log').write_text(p.stdout, encoding="utf-8")
 return out,units(out)

def one(us,token):
 matches=[u for u in us if token in u['symbol']]
 assert len(matches)==1,(token,len(matches))
 return matches[0]

def collector(us):
 matches=[u for u in us if '9from_iter17h' in u['symbol'] and len(u['body'])>100]
 assert len(matches)==1,len(matches)
 return matches[0]

def equal(body,native,fields):
 mask={o for r in fields for o in range(r['offset'],r['offset']+4)}
 return len(body)==len(native) and all(a==b for i,(a,b) in enumerate(zip(body,native)) if i not in mask)

def forward_bridge(us):
 b=one(us,'9tree_next17h')
 return len(b['body'])==5 and b['body'][0]==0xe9 and len(b['fields'])==1 and 'btree..map..Iter' in b['fields'][0]['symbol'] and '4next17h' in b['fields'][0]['symbol']

def main():
 OUT.mkdir(parents=True,exist_ok=True)
 for line in (HERE/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
  digest,file=line.split(None,1);assert sha((HERE/file.strip()).read_bytes())==digest,file
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==DIGEST
 e=ELFFile(io.BytesIO(data))
 def read(va,n):
  matches=[s for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']]
  assert len(matches)==1,hex(va)
  s=matches[0];return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
 native=read(START,END-START)
 assert native.hex()==(HERE/'native.hex').read_text(encoding="utf-8").strip()
 fdes=[x for x in e.get_dwarf_info().EH_CFI_entries() if hasattr(x,'header') and 'initial_location' in x.header]
 fde=next(x for x in fdes if x['initial_location']==START)
 assert fde['address_range']==END-START
 caller=read(0x28b45dd,5);assert caller[0]==0xe8 and 0x28b45e2+struct.unpack('<i',caller[1:])[0]==START
 caller_fde=next(x for x in fdes if x['initial_location']<=0x28b45dd<x['initial_location']+x['address_range'])
 md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
 ins=list(md.disasm(native,START));assert sum(i.size for i in ins)==len(native)
 boundaries={i.address for i in ins}; branches=[]
 for i in ins:
  if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==capstone.x86.X86_OP_IMM:
   target=i.operands[0].imm
   if START<=target<END:assert target in boundaries
   branches.append([hex(i.address),i.mnemonic,hex(target)])
 first,us=build('first');_,repeat=build('repeat')
 c=collector(us);c2=collector(repeat)
 assert c==c2
 assert equal(c['body'],native,c['fields'])
 assert len(c['body'])==834 and len(c['fields'])==8
 assert forward_bridge(us)
 # These are native destinations, not guessed link locations of the probe.
 expected=[(101,4,'9tree_next17h',0x23874c0),(295,9,'12handle_error',0x64df498),
 (304,9,'malloc',0x64df480),(564,4,'9tree_next17h',0x23874c0),
 (712,4,'7reserve21do_reserve_and_handle',0x231e050),(792,9,'12handle_error',0x64df498),
 (822,9,'sdallocx',0x64df4a0),(830,4,'_Unwind_Resume',0x63f0a50)]
 def destinations(b):
  return [START+o+4+struct.unpack('<i',b[o:o+4])[0] for o,_,_,_ in expected]
 assert destinations(native)==[x[3] for x in expected]
 rels={r['r_offset']:r for s in e.iter_sections() if s['sh_type']=='SHT_RELA' for r in s.iter_relocations()}
 slot_targets={0x64df498:0x141e264,0x64df480:0x6355830,0x64df4a0:0x635de30}
 for slot,target in slot_targets.items():assert rels[slot]['r_info_type']==8 and rels[slot]['r_addend']==target
 jump=read(0x63f0a50,6);assert jump[:2]==b'\xff\x25'
 slot=0x63f0a56+struct.unpack('<i',jump[2:])[0];assert slot==0x64ee178
 assert rels[slot]['r_info_type']==7
 assert e.get_section_by_name('.dynsym').get_symbol(rels[slot]['r_info_sym']).name=='_Unwind_Resume'
 placements=[];placed=bytearray(c['body'])
 for r,(o,typ,token,dest) in zip(c['fields'],expected):
  assert r['offset']==o and r['type']==typ and r['addend']==-4 and token in r['symbol'],r
  placed[o:o+4]=struct.pack('<i',dest+r['addend']-(START+o))
  placements.append(dict(**r,native_destination=hex(dest),resolved_slot_target=hex(slot_targets[dest]) if dest in slot_targets else None))
 assert bytes(placed)==native
 negative=[]
 for i in [0,829]:
  b=bytearray(native);b[i]^=1;assert not equal(c['body'],b,c['fields']);negative.append('unmasked byte '+str(i))
 assert not equal(c['body'],native+b'\0',c['fields']);negative.append('extent extension')
 for o,_,_,_ in expected:
  b=bytearray(native);b[o]^=1
  assert equal(c['body'],b,c['fields']) and destinations(b)!=destinations(native)
  negative.append('masked operand rejected by destination '+str(o))
 mutations={
  'early-inline':lambda file,s:s.replace('    fn next(&mut self)', '    #[inline(always)]\n    fn next(&mut self)') if file=='history.rs' else s,
  'reverse-tree':lambda file,s:s.replace('    tree.next()','    tree.next_back()') if file=='history.rs' else s,
 }
 controls={}
 for name,change in mutations.items():
  _,mus=build(name,change);mc=collector(mus)
  match=equal(mc['body'],native,mc['fields']);bridge=forward_bridge(mus)
  assert not (match and bridge)
  controls[name]=dict(extent=len(mc['body']),body_sha256=sha(mc['body']),equal_except_fields=match,forward_bridge=bridge)
  (OUT/(name+'.hex')).write_text(mc['body'].hex()+'\n', encoding="utf-8")
 logs=[]
 for opt in ['0','3']:
  exe=OUT/('cases-'+opt)
  p=run(['rustc','+1.95.0','--edition=2024','--test','-Copt-level='+opt,'-Coverflow-checks=yes','-Awarnings',str(first/'probe.rs'),'-o',str(exe)])
  test=run([str(exe),'--test-threads=1']);logs.append(test.stdout)
 # A wrong flat direction must also fail behavioral tests, not merely bytes.
 bad=OUT/'bad-flat';shutil.copytree(first,bad,dirs_exist_ok=True)
 source=(bad/'history.rs').read_text(encoding="utf-8").replace('rows.next()', 'rows.next_back()');(bad/'history.rs').write_text(source, encoding="utf-8")
 exe=bad/'cases'
 run(['rustc','+1.95.0','--edition=2024','--test','-Copt-level=3','-Awarnings',str(bad/'probe.rs'),'-o',str(exe)])
 result=run([str(exe),'--test-threads=1'],ok=False);assert result.returncode!=0 and 'test result: FAILED' in result.stdout
 logs.append(result.stdout)
 # Record the compiler bridge and downstream extents without claiming identity.
 bridge=one(us,'9tree_next17h');callee=one(us,bridge['fields'][0]['symbol'])
 reserve=one(us,'7reserve21do_reserve_and_handle')
 report=dict(target_sha256=DIGEST,base=json.loads((HERE/'inputs.json').read_text(encoding="utf-8"))['base'],
 compiler=run(['rustc','+1.95.0','-Vv']).stdout,capstone=capstone.__version__,pyelftools=elftools.__version__,
 flags=FLAGS,start=hex(START),end=hex(END),fde_offset=fde.offset,
 caller=dict(site='0x28b45dd',bytes=caller.hex(),fde_start=hex(caller_fde['initial_location']),fde_size=caller_fde['address_range']),
 source_symbol=c['symbol'],source_sha256=sha(c['body']),native_sha256=sha(native),extent=834,
 raw_equal=sum(a==b for a,b in zip(c['body'],native)),equal_outside_relocations=802,compared_outside_relocations=802,
 evaluated_placement_equal=834,relocations=placements,cfg_branches=branches,
 bridge=dict(symbol=bridge['symbol'],bytes=bridge['body'].hex(),fields=bridge['fields'],callee_extent=len(callee['body']),native_callee_extent=0x214),
 reserve=dict(extent=len(reserve['body']),sha256=sha(reserve['body'])),
 negative_controls=negative,compiled_controls=controls,tests_per_profile=3,flat_corruption_rejected=True,
 full_linked_identity=False,new_helper_credit=0)
 (OUT/'comparison.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
 (OUT/'compiler.hex').write_text(c['body'].hex()+'\n', encoding="utf-8")
 (OUT/'tests.log').write_text('\n'.join(logs), encoding="utf-8")
 print(json.dumps({k:report[k] for k in ['extent','raw_equal','equal_outside_relocations','evaluated_placement_equal','compiled_controls','tests_per_profile','full_linked_identity']},indent=2))

if __name__=='__main__':main()
