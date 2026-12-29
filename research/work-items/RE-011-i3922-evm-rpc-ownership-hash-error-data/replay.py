#!/usr/bin/env python3
"""MIT. Complete expectation data comparison; never execute captured instructions."""
import hashlib, io, json, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent; R=P.parents[2]
sys.path.insert(0,str(R/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
b=(R/'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(b).hexdigest()==SHA
ss=sections(b)
def read(a,n):
 s=next(s for s in ss if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size'])
 return b[s['offset']+a-s['address']:s['offset']+a-s['address']+n]
e=ELFFile(io.BytesIO(b))
rels={x['r_offset']:dict(x.entry) for x in e.get_section_by_name('.rela.dyn').iter_relocations()}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
fdes={f['start']:f for f in eh_frame_records(b)[1]}
out={'target':SHA,'fdes':[],'windows':[],'tables':[],'data':[]}
for a in [0x26944d0,0x2697220,0x1df1480,0x5c4f180,0x26a1be0]:
 f=fdes[a];raw=read(a,f['end']-a)
 assert sum(i.size for i in md.disasm(raw,a))==len(raw)
 out['fdes'].append(dict(f,sha256=hashlib.sha256(raw).hexdigest()))
# Complete length helper, plus the caller and byte-reader/formatter data edges.
for a,z in [(0x26945e8,0x26945f9),(0x2697220,0x26972be),
 (0x1df1547,0x1df155b),(0x1df15a8,0x1df15cb),(0x1df15d8,0x1df15fe),
 (0x5c4f180,0x5c4f197),(0x26a1be0,0x26a1bf9)]:
 ins=list(md.disasm(read(a,z-a),a));assert sum(i.size for i in ins)==z-a,(hex(a),hex(z),sum(i.size for i in ins))
 out['windows'].append({'start':hex(a),'end':hex(z),'instructions':[f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins]})
def edge(a,target):
 i=next(md.disasm(read(a,15),a));o=i.operands[-1]
 actual=o.imm if o.type==capstone.x86.X86_OP_IMM else i.address+i.size+o.mem.disp
 assert actual==target,(hex(a),hex(actual),hex(target))
for a,t in [(0x26945eb,0x2697220),(0x26945f7,0x26945eb),
 (0x269722a,0x459340),(0x2697241,0x4307bb),(0x2697269,0x64371c0),
 (0x2697276,0x2cf1300),(0x1df1547,0x641ffc0),(0x1df15b2,0x6435470),
 (0x1df15e2,0x641ffc0),(0x26a1beb,0x94517e)]:edge(a,t)
# The loaded pointer is a RELATIVE relocation, not the all-zero file word.
def table(a,header,formatter):
 raw=read(a,32); assert raw==struct.pack('<4Q',*header,0)
 rr=[v for k,v in rels.items() if a<=k<a+32]
 assert len(rr)==1 and rr[0]['r_offset']==a+24
 r=rr[0];assert (r['r_info_type'],r['r_info_sym'],r['r_addend'])==(8,0,formatter)
 out['tables'].append({'address':hex(a),'raw':raw.hex(),'relocation':r,'loaded':(raw[:24]+struct.pack('<Q',formatter)).hex()})
for a,h,f in [(0x64371c0,(0,16,8),0x5c4f180),(0x641ffc0,(0,0,1),0x26a1be0),(0x6435470,(0,0,1),0x26a1be0)]:table(a,h,f)
program=b'\x08exactly \xc0\x06 bytes\x00'
for a,raw in [(0x459340,struct.pack('<Q',32)),(0x4307bb,program),(0x94517e,b'u8')]:
 assert read(a,len(raw))==raw
 out['data'].append({'address':hex(a),'length':len(raw),'raw':raw.hex()})
# Resolve compiler table references using ELF relocations, never names of anon sections.
def compiler_tables(blob):
 elf=ELFFile(io.BytesIO(blob));syms=elf.get_section_by_name('.symtab')
 def refer(section,offset):
  rs=[s for s in elf.iter_sections() if s['sh_type']=='SHT_RELA' and s['sh_info']==section]
  found=[r for s in rs for r in s.iter_relocations() if r['r_offset']==offset]
  assert len(found)==1
  r=found[0];assert r['r_info_type']==1
  sym=syms.get_symbol(r['r_info_sym'])
  return sym,int(sym['st_value'])+r['r_addend']
 answer=[]
 for name,marker,target in [('TEXT_EXPECTED','$RF$str',0x5c4f180),('BYTE_EXPECTED','ByteExpected',0x26a1be0)]:
  root=syms.get_symbol_by_name(name)[0]
  sym,off=refer(root['st_shndx'],root['st_value']+8)
  section=elf.get_section(sym['st_shndx']);raw=section.data()[off:off+32]
  fn,fn_off=refer(sym['st_shndx'],off+24)
  assert marker in fn.name and fn_off==0
  assert len([r for s in elf.iter_sections() if s['sh_type']=='SHT_RELA' and s['sh_info']==sym['st_shndx'] for r in s.iter_relocations() if off<=r['r_offset']<off+32])==1
  targets=[x for x in out['tables'] if x['relocation']['r_addend']==target]
  for t in targets:
   assert raw.hex()==t['raw']
   assert (raw[:24]+struct.pack('<Q',target)).hex()==t['loaded']
  # Fresh function extent is retained even though it is not an identity candidate.
  answer.append({'name':name,'raw':raw.hex(),'source_formatter_bytes':elf.get_section(fn['st_shndx'])['sh_size'],'target_formatter_bytes':fdes[target]['end']-target,'copies':len(targets)})
 width=syms.get_symbol_by_name('HASH_WIDTH')[0]
 assert width['st_size']==8
 assert elf.get_section(width['st_shndx']).data()[width['st_value']:width['st_value']+8]==struct.pack('<Q',32)
 formatter=syms.get_symbol_by_name('hash_expected')[0]
 fmt_relocs=[r for s in elf.iter_sections() if s['sh_type']=='SHT_RELA' and s['sh_info']==formatter['st_shndx'] for r in s.iter_relocations() if r['r_info_type']==2]
 assert len(fmt_relocs)==1
 fr=fmt_relocs[0]; fs=syms.get_symbol(fr['r_info_sym']); pos=fs['st_value']+fr['r_addend']+4
 assert elf.get_section(fs['st_shndx']).data()[pos:pos+len(program)]==program
 data=[s.data() for s in elf.iter_sections() if s['sh_type']=='SHT_PROGBITS' and s['sh_flags']&2 and not s['sh_flags']&4]
 for d in out['data']:assert any(bytes.fromhex(d['raw']) in x for x in data)
 return answer
with tempfile.TemporaryDirectory(prefix='w43-error-data-',dir=R/'work') as tmp:
 builds=[]
 for k in range(2):
  obj=Path(tmp)/f'probe{k}.o'
  subprocess.run(['rustc','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','overflow-checks=yes',str(P/'probe.rs'),'-o',str(obj)],check=True,capture_output=True)
  blob=obj.read_bytes();builds.append(blob)
  results=compiler_tables(blob)
 assert builds[0]==builds[1]
 out['source_tables']=results
 exe=Path(tmp)/'probe'
 subprocess.run(['rustc','--edition=2021','-C','opt-level=3',str(P/'probe.rs'),'-o',str(exe)],check=True)
 behavior=subprocess.check_output([str(exe)],text=True).strip()
 assert behavior=='PASS: 34 width expectations, string forwarding, and byte expectation'
 out['behavior']=behavior
# Every physical table byte and every semantic relocation target must distinguish mutations.
controls=0
def validate(raw, relocation, expected):
 assert len(raw)==32 and raw.hex()==expected['raw']
 assert relocation==expected['relocation']
for t in out['tables']:
 raw=bytes.fromhex(t['raw']);loaded=bytes.fromhex(t['loaded'])
 for i in range(32):
  bad=bytearray(raw);bad[i]^=1
  try:validate(bytes(bad),t['relocation'],t)
  except AssertionError:controls+=1
  else:raise AssertionError('table mutation accepted')
 for wrong in [0, t['relocation']['r_addend']+1, 0x5c4f180 if t['relocation']['r_addend']==0x26a1be0 else 0x26a1be0]:
  bad=dict(t['relocation'],r_addend=wrong)
  try:validate(raw,bad,t)
  except AssertionError:controls+=1
  else:raise AssertionError('relocation mutation accepted')
for t in out['tables']:
 validate(bytes.fromhex(t['raw']), t['relocation'], t)
 for raw in [bytes.fromhex(t['raw'])[:-1],bytes.fromhex(t['raw'])+b'\0']:
  try:validate(raw,t['relocation'],t)
  except AssertionError:controls+=1
  else:raise AssertionError('extent mutation accepted')
assert out['tables'][0]['raw']!=out['tables'][1]['raw']
out['controls']=controls
out['data_bytes']=sum(d['length'] for d in out['data'])+96
if '--record' in sys.argv:
 print(json.dumps(out,indent=2))
else:
 assert out==json.loads((P/'observations.json').read_text(encoding="utf-8"))
 print(f"PASS: {out['data_bytes']} complete physical data bytes; 3 RELATIVE records; 2 fresh identical Rust objects; {controls} corruption controls; no target execution")
