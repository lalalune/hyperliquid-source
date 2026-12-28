#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import hashlib,io,itertools,json,os,struct,subprocess,tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
from transfer import analyze
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
ELF=Path(os.environ.get('NODE115_ELF',str(ROOT/'artifacts/node/115/hl-node')))
sha=lambda b:hashlib.sha256(b).hexdigest()
d=json.loads((P/'focused.json').read_text(encoding="utf-8"));blob=ELF.read_bytes()
assert sha(blob)==d['target_sha256']=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
e=ELFFile(io.BytesIO(blob))
def read(a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 raise AssertionError(hex(a))
for c in d['chunks']:
 assert read(c['va'],len(bytes.fromhex(c['hex']))).hex()==c['hex']
for f in d['ranges']:
 for c in f['unwind']:
  raw=bytes.fromhex(c['hex']);assert read(c['va'],len(raw))==raw
  assert struct.unpack_from('<I',raw)[0]+4==len(raw)
 fd,ci=f['unwind'];raw=bytes.fromhex(fd['hex'])
 assert fd['va']+4-struct.unpack_from('<I',raw,4)[0]==ci['va']
 # All selected CIEs use DW_EH_PE_pcrel|sdata4 for FDE PC/range.
 # Original CIE bytes are authenticated above; exact zR encoding checked.
 cr=bytes.fromhex(ci['hex'])
 assert (cr[8:17]==bytes.fromhex('017a5200017810011b') or (cr[8:19]==bytes.fromhex('017a504c5200017810079b') and cr[23:25]==b'\x1b\x1b'))
 assert fd['va']+8+struct.unpack_from('<i',raw,8)[0]==f['start']
 assert f['start']+struct.unpack_from('<i',raw,12)[0]==f['end']
actual=[]
for sec in e.iter_sections():
 if sec['sh_type']=='SHT_RELA':
  for r in sec.iter_relocations():
   if r['r_offset'] in [v['slot'] for v in d['dynamic_relocations']]:
    sy=e.get_section(sec['sh_link']).get_symbol(r['r_info_sym']).name if r['r_info_sym'] else ''
    actual.append(dict(slot=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=sy))
assert actual==d['dynamic_relocations']
assert {r['slot']:(r['type'],r['addend'],r['symbol']) for r in actual}=={0x64e4e70:(8,0x5bbc210,''),0x64df508:(6,0,'memcpy'),0x6474550:(8,0x3ced370,'')}
start=0x3b917f0;original=read(start,168)
assert read(0x3f13ac4,4)==bytes.fromhex('31ffff16') # zero argument and call [rsi]
caller=read(0x44ec4e8,5);assert caller[0]==0xe8 and 0x44ec4ed+struct.unpack_from('<i',caller,1)[0]==start
flags=['--edition','2024','--crate-type','lib','--emit=obj','-C','opt-level=3','-C','panic=abort','-C','relocation-model=static','-Z','tls-model=initial-exec']
work=Path.cwd()/'work';work.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix='w28-dispatch-',dir=work) as td:
 def build(n):
  obj=Path(td)/f'build{n}.o'
  subprocess.run(['rustc','+1.95.0',*flags,'dispatch.rs','-o',str(obj.resolve())],cwd=P,env={**os.environ,'RUSTC_BOOTSTRAP':'1'},check=True)
  f=ELFFile(io.BytesIO(obj.read_bytes()));s=f.get_section_by_name('.symtab').get_symbol_by_name('maximal_dispatch')[0];sec=f.get_section(s['st_shndx']);raw=sec.data()[s['st_value']:s['st_value']+s['st_size']]
  rs=f.get_section_by_name('.rela'+sec.name);st=f.get_section(rs['sh_link'])
  rels=[dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=st.get_symbol(r['r_info_sym']).name) for r in rs.iter_relocations()]
  return raw,rels
 raw,rels=build(1);assert (raw,rels)==build(2)
bindings=dict(local=0x3b87660,foreign=0x3b90750,queued=0x3f13ab0,initialize=0x64e4e70,memcpy=0x64df508,callback=0x6474550,tls_got=0x7001000)
symbols={'WORKER':'tls_got','INITIALIZE':'initialize','CALLBACK':'callback','local':'local','foreign':'foreign','queued':'queued','memcpy':'memcpy'}
bound=bytearray(raw)
for r in rels:
 assert r['type'] in [2,4,9,10,22]
 o=r['offset'];v=bindings[symbols[r['symbol']]]+r['addend']-(start+o if r['type']!=10 else 0)
 bound[o:o+4]=struct.pack('<i' if r['type']!=10 else '<I',v)
restored=bytearray(bound)
for r in rels:restored[r['offset']:r['offset']+4]=raw[r['offset']:r['offset']+4]
assert restored==raw
fixtures=list(itertools.product([False,True],repeat=3));seen=set();cs=set();summaries=[]
for fixture in fixtures:
 a,s,allins=analyze(original,start,bindings,fixture)
 b,t,allcmp=analyze(bytes(bound),start,bindings,fixture)
 assert a==b,(fixture,a,b)
 first,second,same=fixture
 expected=[] if first else [('initialize',)]
 if first or second and same: expected.append(('local',('out',0),('capture',0),('initial' if first else 'reloaded',0)))
 elif second:expected.append(('foreign',('out',0),('registry',0x80),('reloaded',0),('capture',0)))
 else:
  data=tuple(('capture_byte',j) for j in range(136))
  expected.extend([('copy',('capture',0),136,data),('queued',('out',0),bindings['callback'],(('registry',0x80),data))])
 assert a==expected
 summaries.append(dict(fixture=fixture,summary_sha256=sha(repr(a).encode())))
 seen|=s;cs|=t
assert seen==allins and cs==allcmp
# Corruption controls target each decision, transported input, helper edge,
# capture extent, TLS reload, and return/stack preservation. Unsupported forms
# fail closed; that is recorded separately from unequal transfer summaries.
mutations=[('initial_tls_offset',0x3b91804,0x79),('initial_tls_branch',0x3b91810,0x75),('initializer_slot',0x3b9181c,0x51),('registry_indirection',0x3b91822,0x08),('queue_offset',0x3b91826,0x81),('reload_tls_offset',0x3b9182e,0x25),('reload_branch',0x3b91832,0x75),('registry_field',0x3b91837,0x18),('registry_equal_branch',0x3b9183b,0x74),('local_context',0x3b91842,0xf6),('local_call',0x3b91844,0x19),('return_pointer',0x3b9184a,0xf0),('stack_restore',0x3b9184e,0x90),('copy_length',0x3b91860,0x87),('copy_source',0x3b91866,0xf6),('copy_slot',0x3b91869,0x9c),('queue_frame_offset',0x3b91871,0x10),('callback_data',0x3b91875,0xd8),('frame_pointer',0x3b9187d,0x10),('queued_call',0x3b91882,0x2b),('foreign_context',0x3b91890,0xf1),('foreign_call',0x3b91892,0xbb)]
controls=[]
for name,va,v in mutations:
 changed=bytearray(original);changed[va-start]=v;assert changed!=original
 rejection=None
 for fixture in fixtures:
  try:
   a,_,_=analyze(bytes(changed),start,bindings,fixture)
   b,_,_=analyze(bytes(bound),start,bindings,fixture)
   if a!=b:rejection='unequal summary';break
  except (AssertionError,KeyError,TypeError,IndexError):rejection='outside checked transfer domain';break
 assert rejection,name
 controls.append(dict(name=name,va=hex(va),replacement=v,rejection=rejection))
for name,changed in [('truncated',original[:-1]),('extended',original+b'\x90')]:
 rejected=False;coverage=set()
 try:
  for fixture in fixtures:
   _,s,allchanged=analyze(changed,start,bindings,fixture);coverage|=s
  rejected=coverage!=allchanged
 except (AssertionError,KeyError,IndexError):rejected=True
 assert rejected
 controls.append(dict(name=name,rejection='incomplete CFG coverage'))
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
listing=lambda data:'\n'.join(f'{i.address:#x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}'.rstrip() for i in md.disasm(data,start))+'\n'
result=dict(target_sha256=d['target_sha256'],source_sha256=sha((P/'dispatch.rs').read_bytes()),rustc=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),capstone=capstone.__version__,flags=flags,environment={'RUSTC_BOOTSTRAP':'1'},target_range=[hex(start),hex(start+len(original))],target_length=len(original),compiler_length=len(raw),target_body_sha256=sha(original),compiler_raw_hex=raw.hex(),compiler_body_sha256=sha(raw),compiler_relocations=rels,bindings=bindings,tls_binding_note='Synthetic symbolic GOT address only; it contains the observed TLS offset -0x488. No linked-byte identity is claimed.',fixtures=summaries,target_instructions=len(seen),compiler_instructions=len(cs),controls=controls,comparison_mode='extent-mismatch',normalization_masks=[])
for name,value in [('comparison.json',json.dumps(result,indent=2)+'\n'),('observations.txt',listing(original)),('compiler.txt',listing(bytes(bound)))]:
 dest=work/('w28-dispatch-'+name);dest.write_text(value, encoding="utf-8")
 if (P/name).exists():assert (P/name).read_text(encoding="utf-8")==value,('archived output drift',name)
if (P/'MANIFEST.sha256').exists():
 for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
  digest,name=line.split('  ',1);assert sha((P/name).read_bytes())==digest,name
print(f'PASS: full target digest; seven FDE/CIE pairs; three dynamic relocations; caller xref; duplicate rustc builds; {len(fixtures)} TLS partitions; complete CFG coverage {len(seen)}/{len(cs)} instructions; {len(controls)} corruption controls; target/compiler extents {len(original)}/{len(raw)}; archived output and manifest checks')
