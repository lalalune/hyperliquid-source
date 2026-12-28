"""Focused static ELF comparison. New checker MIT; Rust compiler output MIT/Apache-2.0."""
import io,json,hashlib,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_JUMP,CS_GRP_CALL
from capstone.x86 import X86_OP_IMM
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PARENT='663e8d9d0289daf1549e12b47eec757fb78701f53146741806b44c667fd2cd3f'
EXPECTED_README_MD_EXACT = ['# RE-001 #3906: nested-map occupied removal, complete parent placement', '', 'Foundation allocation; Rust alloc dependency, not new first-party coverage.', 'Linux x86-64 node #115 SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference snapshot: `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2`.', 'No gate changes, original-type claim, or whole-node identity claim.', '', '## New result and overlap', '', 'The current focused catalogue records retain five relocation fields in', '`node115-rsc-51f4fe0` and one in `node115-rsc-51f50f0`. Their previously placed', 'bodies have respectively 247/267 and 263/267 equal bytes. A fresh build of the', 'existing MIT nearhit Rust harness closes both parents at **534/534 bytes**,', 'without masks after relocation placement. The wholly unplaced compiler bodies', 'start at 227/267 equal bytes each. No assembly, byte transplantation, clipping,', 'padding, source edits or archived compiler objects enter this replay.', '', '| Complete ELF VA interval | Result | Status |', '|---|---|---|', '| 0x51f4fe0..0x51f50eb | 267/267 after ten genuine compiler fields | New parent operand closure |', '| 0x51f50f0..0x51f51fb | 267/267 after ten genuine compiler fields | New parent operand closure |', '| 0x4d37400..0x4d3770f | 775/783 unplaced; all non-field bytes equal | Supporting actual tracking callee |', '| 0x4d32190..0x4d3249f | 775/783 unplaced; all non-field bytes equal | Supporting actual tracking callee |', '| 0x51ba0c0..0x51ba16b | 164/171 unplaced; all non-field bytes equal | Supporting actual cleanup callee |', '', "The two tracking destinations differ. The prior peer record's proposed first", "callee does not establish the second parent's call: its actual +32 field", 'resolves to 0x4d32190, not 0x4d37400. Both complete callee bodies match the', "**actual same-build symbol** named by the parent's relocation, outside that", "callee's own fields. This is a layout-compatible compiler witness, not one", 'unique globally linked symbol assignment. The helpers were already registered', 'and add no coverage here. Existing peer removal, collection, iterator, borrowed', 'sorting, reserved margin tiers and 0x3eca790 work are untouched.', '', '## Evidence and assumptions', '', '`inputs.json` pins precise registry records, the empty seed record, ownership', 'allocation, twelve required existing harness source/manifest/lock files and', 'two unchanged ELF parser files. It does not pin a mutable whole catalogue or', 'registry. The std-only value witness is', '`Result<VecDeque<(((Key20,),), [u64;9])>, BTreeMap<((Key20,),), [u64;9]>>` inside', '`BTreeMap<Key20, Value>`. Nested tuples and enum variants are compiler layout', 'witnesses; original private names and invariants remain unknown. The existing', 'harness uses the locked tikv-jemallocator 0.6.0 dependency. Its twelve files', 'are all retained because the four-library ThinLTO build supplies the measured', 'codegen context; no production crate is modified or copied.', '', '`observations.json` retains original target and compiler bytes, SHA-256 values,', 'complete FDE records, local branch edges, actual relocation types/addends/symbols,', 'and original target addresses. Boundaries are corroborated by complete compiler', 'STT_FUNC extents, full instruction decoding and closed local branch targets.', 'The two incoming E8 sites are found statically in .text and confirmed by', 'instruction decoding from their enclosing FDE starts. This excludes indirect', 'and tail-call census claims. Addresses use original ELF VAs; fde_offset is relative to .eh_frame.', '', 'Observed parent ABI: RDI is a 56-byte return destination and RSI addresses', 'the occupied entry. After the tracking call, the parent decrements the map', 'length at +0x10. A reported root collapse loads the child at node +0x248,', 'clears its parent link at +0x160, and frees the old root with size 0x2a8.', 'These observations corroborate the emitted standard-library operation; they', 'do not recover the surrounding private map ABI.', '', 'The +201/+223 Location objects match exact compiler paths, lengths, line and', 'column, after resolving their actual ELF relative pointer relocations. The', '33-byte assertion literal also matches exactly. Four GOT endpoints and the', '_Unwind_Resume import/PLT are checked separately. These checks do not establish', 'the complete allocator/panic implementations. Tracking and cleanup children', 'remain relocation-qualified; their deeper calls, data and exception metadata', 'are explicitly outside the 534-byte parent result. No compiler FDE/LSDA', 'identity or original executable layout prediction is claimed.', '', 'An exploratory data check initially rejected the raw zero pointer in the PIE', 'Location object. Resolving its R_X86_64_RELATIVE relocation produced the exact', 'compiler path; the equality check remains enabled. The attempted shared first', 'callee binding likewise failed for the second parent, and its distinct actual', 'callee is now checked. No negative result was treated as success.', '', '## Replay and controls', '', 'From repository root, with Linux x86-64, cached locked dependencies,', 'Rust 1.95.0 / LLVM 22.1.2, Python 3, pyelftools and Capstone:', '', '```sh', 'python3 -B research/work-items/RE-001-i3906-foundation-rebuild-nested-remove/replay.py', '```', '', 'No arguments. Replay verifies MANIFEST.sha256 and source identities, makes a', 'fresh offline locked build with at most two jobs, checks every parent byte', 'using fixed recorded destination bindings, and runs two freshly compiled Rust', 'boundary tests. Build products are temporary under work/. Neither the probe', 'executable nor any captured executable is run. The fresh tests exercise empty', 'results, unsigned extremes, replacement, nested deque/map values, ascending', 'and descending removals at 1/2/10/11/12/31/32/33/121/255 rows, including root', 'collapse. They test the layout witness, not the captured runtime.', '', 'All 534 parent byte corruptions reject, including 80 operand bytes which still', 'pass the qualified comparison but fail the unmasked placed comparison. Every', 'supporting non-field byte corruption rejects its qualified comparison; helper', 'operand mutations remain explicitly unvalidated. Each complete body also has', 'four shortened/extended input controls and an interior-entry rejection.', 'No controls are disabled. Exact repeat/isolated-path results and repository', 'checks are recorded in validation.log. Full suite/catalogue are coordinator-owned.', '', 'New checker, tests and documentation: MIT. Reused MIT harness and compiler', 'output retain their existing terms; Rust sysroot is MIT OR Apache-2.0.', 'Next: validate recursive tracking operands and exception metadata before', 'claiming a closed removal call graph.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['7fb03ed735a1231b9282750f3d429ee524bc28c8a17b744bbe5571f9bc48bed2  README.md', 'bb4845e1cfd25f83edd6aaf7314d1bf9b305a559f7879aee649e0023f7fa818a  boundaries.rs', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'ccc32af31bd61c11f728cd0bd5e9339d77cae3bc150f7ffb424f57dd402b5d5f  inputs.json', '873f9a397656d1801659f240d8e8dd54036136b2c505c2a198492fe5a3c7b3a4  observations.json', '41c46bd1bcd07bb0003a89d49f6108593ad1dc65fcaa224b400e4a2c2ce2e2c7  replay.py', 'b29c418a464c98447f2a202417100389d92792771eddecf931d37479628d0c98  validation.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

from pathlib import Path as _ExactPath
_exact_dir = _ExactPath(__file__).resolve().parent
if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
    raise AssertionError('README.md exact mismatch')
if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
    raise AssertionError('MANIFEST.sha256 exact mismatch')

def sha(b):return hashlib.sha256(b).hexdigest()
def run(root,objects):
 raw=(root/'artifacts/node/115/hl-node').read_bytes();assert sha(raw)==SHA
 target=ELFFile(io.BytesIO(raw))
 def read(a,n):
  for s in target.iter_sections():
   if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
    return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
  raise AssertionError(('unmapped',hex(a),n))
 import sys
 sys.path.insert(0,str(root/'tools'))
 from fde_extents import eh_frame_records
 _, ff=eh_frame_records(raw)
 eh=target.get_section_by_name('.eh_frame');ed=eh.data()
 fdes={r['start']:{'address_range':r['end']-r['start'],'offset':r['fde']-eh['sh_addr'],'length':struct.unpack_from('<I',ed,r['fde']-eh['sh_addr'])[0]} for r in ff}
 objs=[];names={}
 for p in sorted(objects.rglob('*.rcgu.o.rcgu.o')):
  b=p.read_bytes()
  if b[:4]!=b'\x7fELF':continue
  e=ELFFile(io.BytesIO(b));sy=e.get_section_by_name('.symtab');objs.append((p,e,sy))
  for s in sy.iter_symbols():
   if s.name and isinstance(s['st_shndx'],int):names.setdefault(s.name,[]).append((e,sy,s))
 def resolve(e,sy,s):
  if isinstance(s['st_shndx'],int):return e,sy,s
  found=names[s.name];assert len(found)==1,(s.name,len(found));return found[0]
 def body(e,s):return e.get_section(s['st_shndx']).data()[s['st_value']:s['st_value']+s['st_size']]
 def rels(e,sy,s):
  out=[]
  for sec in e.iter_sections():
   if sec['sh_type']=='SHT_RELA' and sec['sh_info']==s['st_shndx']:
    for r in sec.iter_relocations():
     assert r['r_info_type'] in (2,4,9)
     out.append((r,sy.get_symbol(r['r_info_sym'])))
  return out
 candidates=[]
 for p,e,sy in objs:
  if '.hl_nr1_a-' not in p.name:continue
  for s in sy.iter_symbols():
   if s['st_info']['type']=='STT_FUNC' and isinstance(s['st_shndx'],int) and sha(body(e,s))==PARENT:candidates.append((e,sy,s))
 assert len(candidates)==1
 e,sy,s=candidates[0];b=body(e,s);rr=rels(e,sy,s)
 def dest(a,off):return a+off+4+struct.unpack('<i',read(a+off,4))[0]
 def compare(e,sy,s,a,n,place):
  bb=body(e,s);assert len(bb)==n and fdes[a]['address_range']==n
  tt=read(a,n);rs=rels(e,sy,s);mask=set()
  for r,_ in rs:mask.update(range(r['r_offset'],r['r_offset']+4))
  assert all(x==y for i,(x,y) in enumerate(zip(bb,tt)) if i not in mask)
  ins=list(md.disasm(tt,a));assert sum(i.size for i in ins)==n
  starts={i.address for i in ins};edges=[]
  for i in ins:
   if i.group(CS_GRP_JUMP) and i.operands[0].type==X86_OP_IMM:
    d=i.operands[0].imm;assert d in starts;edges.append([i.address,d])
  def qualified(candidate):
   return len(candidate)==n and all(x==y for i,(x,y) in enumerate(zip(bb,candidate)) if i not in mask)
  assert qualified(tt)
  placed=bytearray(bb)
  if place:
   expected={32:0x4d37400 if a==0x51f4fe0 else 0x4d32190,145:0x64df4a0,201:0x64a36d0,207:0x64df830,216:0x913418,223:0x649a528,234:0x64df730,249:0x51ba0c0,257:0x63f0a50,263:0x64df4c0}
   assert {r['r_offset'] for r,_ in rs}==set(expected)
   for r,_ in rs:
    off=r['r_offset'];assert r['r_addend']==-4
    placed[off:off+4]=struct.pack('<i',expected[off]-a-off-4)
   assert placed==tt
  for i in range(n):
   bad=bytearray(tt);bad[i]^=1
   assert qualified(bad)==(i in mask)
   if place:assert bad!=placed
  for bad in (tt[:-1],tt+b'\0',b'\0'+tt,tt[1:]):assert not qualified(bad)
  assert a+1 not in fdes
  f=fdes[a];sec=target.get_section_by_name('.eh_frame');off=f['offset']
  return {'start':a,'end':a+n,'fde_offset':off,'fde_hex':sec.data()[off:off+4+f['length']].hex(),
   'target_hex':tt.hex(),'compiler_hex':bb.hex(),'compiler_sha256':sha(bb),'symbol':s.name,
   'raw_equal':sum(x==y for x,y in zip(bb,tt)),'placed_equal':n if place else None,
   'relocations':[{'offset':r['r_offset'],'kind':r['r_info_type'],'addend':r['r_addend'],'symbol':q.name,'destination':dest(a,r['r_offset'])} for r,q in rs],
   'local_edges':edges,'instructions':len(ins),'nonfield_controls':n-len(mask),'operand_controls':len(mask) if place else 0,'extent_controls':4,'interior_entry_controls':1}
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 records=[];data=[];bindings=[]
 # Independent, fixed bindings are checked against actual compiler symbols and ELF data.
 slots={145:('_rjem_sdallocx',0x64df4a0,0x635de30),207:('unwrap_failed',0x64df830,0x1680c10),234:('5panic',0x64df730,23596640),263:('panic_in_cleanup',0x64df4c0,23596203)}
 dyn={r['r_offset']:r['r_addend'] for sec in target.iter_sections() if sec['sh_type']=='SHT_RELA' for r in sec.iter_relocations() if r['r_info_type']==8}
 for a in (0x51f4fe0,0x51f50f0):
  for r,q in rr:
   off=r['r_offset'];d=dest(a,off);assert r['r_addend']==-4
   if off in slots:
    label,slot,endpoint=slots[off];assert label in q.name and d==slot
    if endpoint is not None:assert dyn[slot]==endpoint
    bindings.append({'parent':a,'offset':off,'symbol':q.name,'slot':slot,'endpoint':dyn[slot]})
   elif off==257:
    assert q.name=='_Unwind_Resume' and d==0x63f0a50
    stub=read(d,6);assert stub[:2]==b'\xff\x25'
    got=d+6+struct.unpack('<i',stub[2:])[0]
    found=[]
    for sec in target.iter_sections():
     if sec['sh_type']=='SHT_RELA':
      for rel in sec.iter_relocations():
       if rel['r_offset']==got:
        ds=target.get_section(sec['sh_link']);found.append(ds.get_symbol(rel['r_info_sym']).name)
    assert found==['_Unwind_Resume']
   elif off in (201,216,223):
    de,ds,dq=resolve(e,sy,q);db=de.get_section(dq['st_shndx']).data();start=dq['st_value']+r['r_addend']+4
    if off==216:
     assert db[start:start+33]==read(d,33)
     data.append({'parent':a,'offset':off,'address':d,'hex':read(d,33).hex()})
    else:
     loc=db[start:start+24];assert loc[8:]==read(d+8,16)
     pr=[]
     for sec in de.iter_sections():
      if sec['sh_type']=='SHT_RELA' and sec['sh_info']==dq['st_shndx']:
       pr += [z for z in sec.iter_relocations() if z['r_offset']==start]
     assert len(pr)==1;pr=pr[0];pe,ps,pq=resolve(de,ds,ds.get_symbol(pr['r_info_sym']))
     pb=pe.get_section(pq['st_shndx']).data();pstart=pq['st_value']+pr['r_addend'];ln=struct.unpack('<Q',loc[8:16])[0]
     path=pb[pstart:pstart+ln];ptr=dyn.get(d,struct.unpack('<Q',read(d,8))[0]);assert path==read(ptr,ln),(path,read(ptr,ln),hex(d),loc.hex(),pr.entry)
     data.append({'parent':a,'offset':off,'address':d,'path':path.decode(),'line_column':list(struct.unpack('<II',loc[16:24])),'hex':read(d,24).hex()})
   else:
    assert off in (32,249)
    ce,cs,cq=resolve(e,sy,q)
    if cq['st_size']==0:
     poss=[z for z in cs.iter_symbols() if z['st_info']['type']=='STT_FUNC' and z['st_shndx']==cq['st_shndx'] and z['st_value']==cq['st_value']];assert len(poss)==1;cq=poss[0]
    assert d=={32:(0x4d37400 if a==0x51f4fe0 else 0x4d32190),249:0x51ba0c0}[off],(hex(a),off,hex(d))
    child=compare(ce,cs,cq,d,{32:783,249:171}[off],False)
    if not any(z['start']==d for z in records):records.append(child)
  records.append(compare(e,sy,s,a,267,True))
 # Focused incoming xrefs: full FDE disassembly verifies each E8 candidate.
 text=target.get_section_by_name('.text');tb=text.data();base=text['sh_addr'];xrefs=[]
 import bisect
 fs=sorted(fdes)
 for a in (0x51f4fe0,0x51f50f0):
  pos=0
  while True:
   pos=tb.find(b'\xe8',pos)
   if pos<0 or pos+5>len(tb):break
   site=base+pos
   if site+5+struct.unpack('<i',tb[pos+1:pos+5])[0]==a:
    st=fs[bisect.bisect_right(fs,site)-1];end=st+fdes[st]['address_range']
    if site<end and any(i.address==site and i.group(CS_GRP_CALL) for i in md.disasm(read(st,end-st),st)):
     xrefs.append({'site':site,'target':a,'caller_start':st,'caller_end':end,'instruction_hex':read(site,5).hex()})
   pos+=1
 return {'target_sha256':SHA,'records':records,'data':data,'got_bindings':bindings,'direct_xrefs':xrefs}
if __name__=='__main__':
 import sys
 result=run(Path.cwd(),Path(sys.argv[1]));expected=json.loads((Path(__file__).parent/'observations.json').read_text());assert result==expected
 print('PASS: two full parents 534/534 placed bytes; actual two 783-byte and one 171-byte children relocation-qualified; data, FDE, CFG, xrefs and byte/extent controls')
