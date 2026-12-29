#!/usr/bin/env python3
# MIT. No required arguments; static-only replay with independently compiled Rust.
import hashlib,io,itertools,json,os,struct,subprocess,tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
from transfer import analyze,START,HELPER
P=Path(__file__).resolve().parent;ROOT=P.parents[2]
sha=lambda b:hashlib.sha256(b).hexdigest()
d=json.loads((P/'focused.json').read_text(encoding="utf-8"))
b=Path(os.environ.get('NODE115_ELF',str(ROOT/'artifacts/node/115/hl-node'))).read_bytes()
assert sha(b)==d['target_sha256']=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
e=ELFFile(io.BytesIO(b))
def read(a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 raise AssertionError(hex(a))
for c in d['chunks']:assert read(c['va'],len(bytes.fromhex(c['hex']))).hex()==c['hex']
f=d['fde'];assert (f['start'],f['end'])==(START,START+60)
for c in f['unwind']:
 raw=bytes.fromhex(c['hex']);assert read(c['va'],len(raw))==raw
 assert struct.unpack_from('<I',raw)[0]+4==len(raw)
fd,ci=f['unwind'];raw=bytes.fromhex(fd['hex']);cr=bytes.fromhex(ci['hex'])
assert cr[8:17]==bytes.fromhex('017a5200017810011b')
assert fd['va']+4-struct.unpack_from('<I',raw,4)[0]==ci['va']
assert fd['va']+8+struct.unpack_from('<i',raw,8)[0]==START
assert struct.unpack_from('<I',raw,12)[0]==60
rels=[]
for s in e.iter_sections():
 if s['sh_type']=='SHT_RELA':
  rels.extend(dict(r.entry) for r in s.iter_relocations() if r['r_offset']==0x6474550)
assert rels==d['callback_relocation']
assert len(rels)==1 and rels[0]['r_info_type']==8 and rels[0]['r_addend']==START
# Dispatcher passes callback-table address to queued helper, which calls [rsi] with null.
edge=read(0x3b91872,7);assert edge[:3]==bytes.fromhex('488d35') and 0x3b91879+struct.unpack_from('<i',edge,3)[0]==0x6474550
assert read(0x3f13ac4,4)==bytes.fromhex('31ffff16')
original=read(START,60)
flags=['--crate-type','lib','--emit=obj','-C','opt-level=3','-C','panic=abort','-C','relocation-model=static','-Z','tls-model=initial-exec']
work=Path.cwd()/'work';work.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix='queued-tls-',dir=work) as td:
 def build(n, source="access.rs", fixture="tls_fixture.rs", helper=HELPER):
  out=Path(td)/f'{n}.o'
  subprocess.run(['rustc','+1.95.0',*flags,source,'-o',str(out.resolve())],cwd=P,env={**os.environ,'RUSTC_BOOTSTRAP':'1'},check=True)
  obj=ELFFile(io.BytesIO(out.read_bytes()));sym=obj.get_section_by_name('.symtab').get_symbol_by_name('queued_tls')[0];s=obj.get_section(sym['st_shndx'])
  raw=s.data()[sym['st_value']:sym['st_value']+sym['st_size']]
  rs=obj.get_section_by_name('.rela'+s.name);st=obj.get_section(rs['sh_link'])
  rr=[dict(offset=r['r_offset'],type=r['r_info_type'],symbol=st.get_symbol(r['r_info_sym']).name,addend=r['r_addend']) for r in rs.iter_relocations()]
  assert len(rr) in (2,3)
  tls=Path(td)/f'tls{n}.o';linked=Path(td)/f'linked{n}.elf'
  subprocess.run(['rustc','+1.95.0',*flags,fixture,'-o',str(tls.resolve())],cwd=P,env={**os.environ,'RUSTC_BOOTSTRAP':'1'},check=True)
  subprocess.run(['ld','-T','place.ld','--defsym',f'initialize={helper:#x}',str(out.resolve()),str(tls.resolve()),'-o',str(linked.resolve())],cwd=P,check=True)
  le=ELFFile(io.BytesIO(linked.read_bytes()));ls=le.get_section_by_name('.symtab').get_symbol_by_name('queued_tls')[0];section=le.get_section(ls['st_shndx'])
  assert ls['st_value']==START
  body=section.data()[ls['st_value']-section['sh_addr']:ls['st_value']-section['sh_addr']+ls['st_size']]
  segments=[dict(t.header) for t in le.iter_segments() if t['p_type']=='PT_TLS']
  assert len(segments)==1 and segments[0]['p_filesz']==0
  assert not any(t['sh_type'] in ('SHT_REL','SHT_RELA') and t['sh_size'] for t in le.iter_sections())
  return raw,rr,body,segments[0]
 candidate,rr,linked,tls_segment=build(0);assert (candidate,rr,linked,tls_segment)==build(1)
 assert linked==original and tls_segment['p_memsz']==0x498
 # Preserve and reproduce the original negative codegen result without cold hint.
 plain=(Path(td)/'unannotated.rs').resolve()
 plain.write_text((P/'access.rs').read_text(encoding="utf-8").replace('    #[cold]\n',''), encoding="utf-8")
 old,old_rr,old_linked,_=build(2,str(plain))
 archived=json.loads((P/'unannotated.json').read_text(encoding="utf-8"))
 assert sha(plain.read_bytes())==archived['source_sha256'] and old.hex()==archived['compiler_hex'] and old_rr==archived['relocations']
 assert len(old)==48 and old_linked!=original
 wrong_fixture=(Path(td)/'wrong_tls.rs').resolve();wrong_fixture.write_text((P/'tls_fixture.rs').read_text(encoding="utf-8").replace('0x498','0x49c'), encoding="utf-8")
 _,_,bad_tls,_=build(3,fixture=str(wrong_fixture));assert bad_tls!=original
 _,_,bad_call,_=build(4,helper=HELPER+1);assert bad_call!=original
 link_controls=[dict(name='wrong_tls_extent',result='linked bytes differ',sha256=sha(bad_tls)),dict(name='wrong_helper',result='linked bytes differ',sha256=sha(bad_call))]
assert [(r['symbol'],r['type'],r['addend']) for r in rr]==[('QUEUED_TLS',22,-4),('QUEUED_TLS',22,-4),('initialize',4,-4)]
fixtures=list(itertools.product(range(256),[0x100000,0x200000,0x100000000],[0,0x345678],[0,0xbad0]))
target_seen=set();compiler_seen=set()
for fixture in fixtures:
 flag,base,incoming,ret=fixture
 expected=(base-0x498,[] if flag else [(HELPER,base-0x498,incoming)])
 a,s,all_t=analyze(original,*fixture);c,t,all_c=analyze(candidate,*fixture,rr)
 linked_summary,ls,la=analyze(linked,*fixture)
 assert a==c==linked_summary==expected,(fixture,a,c,expected)
 target_seen|=s;compiler_seen|=t
assert target_seen==all_t and compiler_seen==all_c
controls=[]
# Mutations address actual target operands/decisions; all valid decoded mutations
# must either disagree with the independent contract or fail closed.
mutations=[('tls_offset',3,0x69),('flag_offset',0x16,0x0d),('flag_value',0x17,1),('reverse_guard',0x18,0x75),('skip_call_branch',0x19,0x20),('incoming_argument',0x1e,0xff),('initializer_pointer',0x2b,0x69),('return_save',0x31,0xcb),('helper_target',0x33,0x0a),('return_pointer',0x39,0xf0),('callee_restore',0x3a,0x59)]
for name,offset,value in mutations:
 changed=bytearray(original);changed[offset]=value;assert changed!=original
 rejection=None
 for fixture in [fixtures[0],(0,0x100000,0x345678,0xbad0),(1,0x100000,0x345678,0xbad0),(255,0x100000,0,0)]:
  try:
   got,_,_=analyze(changed,*fixture)
   exp,_s,_a=analyze(original,*fixture)
   if got!=exp:rejection='unequal transfer';break
  except (AssertionError,KeyError,IndexError):rejection='rejected outside transfer domain';break
 assert rejection,name
 controls.append(dict(name=name,offset=offset,replacement=value,result=rejection))
for name,changed in [('truncated',original[:-1]),('extended',original+b'\x90')]:
 rejected=False;seen=set()
 try:
  for fixture in [fixtures[0],(1,0x100000,0,0)]:
   _,s,all_i=analyze(changed,*fixture);seen|=s
  rejected=seen!=all_i
 except (AssertionError,KeyError,IndexError):rejected=True
 assert rejected;controls.append(dict(name=name,result='incomplete extent/CFG'))
# Relocation corruption cannot be hidden by the abstract bindings.
for index,record in enumerate(rr):
 symbol=record['symbol']+'_'+str(record['offset'])
 bad=[dict(r) for r in rr];bad[index]['addend']=-3
 try:analyze(candidate,0,0x100000,0,0,bad)
 except AssertionError:controls.append(dict(name=symbol+'_addend',result='relocation rejected'))
 else:raise AssertionError('bad relocation accepted')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
def listing(code):return '\n'.join(f'{i.address:#x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}'.rstrip() for i in md.disasm(code,START))+'\n'
result=dict(target_sha256=d['target_sha256'],source_sha256=sha((P/'access.rs').read_bytes()),rustc=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),capstone=capstone.__version__,flags=flags,RUSTC_BOOTSTRAP='1',target_range=[hex(START),hex(START+60)],target_hex=original.hex(),compiler_hex=candidate.hex(),target_sha=sha(original),compiler_sha=sha(candidate),target_length=len(original),compiler_length=len(candidate),comparison='raw-equal-linked-wrapper',linked_hex=linked.hex(),linked_sha256=sha(linked),linked_raw_equal_bytes=len(original),tls_segment=tls_segment,linker=subprocess.check_output(['ld','--version'],text=True).splitlines()[0],link_controls=link_controls,unannotated_length=len(old),normalization_masks=[],relocations=rr,static_fixtures=len(fixtures),target_instructions=len(target_seen),compiler_instructions=len(compiler_seen),controls=controls)
for name,value in [('comparison.json',json.dumps(result,indent=2)+'\n'),('observations.txt',listing(original)),('compiler.txt',listing(candidate)),('linked.txt',listing(linked))]:
 (work/('queued-tls-'+name)).write_text(value, encoding="utf-8")
 assert (P/name).read_text(encoding="utf-8")==value,('archive drift',name)
assert (P/'MANIFEST.sha256').read_text(encoding="utf-8").strip(), 'manifest required'
if True:
 for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
  h,n=line.split('  ',1);assert sha((P/n).read_bytes())==h,n
print(f'PASS target digest, FDE/CIE, callback relocation and xrefs; two identical Rust builds; {len(fixtures)} static cases; complete {len(target_seen)}/{len(compiler_seen)} instruction coverage; {len(controls)+len(link_controls)} corruption controls; linked raw equality {len(original)}/{len(linked)} bytes; archive and manifest')
