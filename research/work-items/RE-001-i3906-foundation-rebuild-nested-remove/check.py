"""Focused static ELF comparison. New checker MIT; Rust compiler output MIT/Apache-2.0."""
import io,json,hashlib,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_JUMP,CS_GRP_CALL
from capstone.x86 import X86_OP_IMM
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PARENT='663e8d9d0289daf1549e12b47eec757fb78701f53146741806b44c667fd2cd3f'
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
 result=run(Path.cwd(),Path(sys.argv[1]));expected=json.loads((Path(__file__).parent/'observations.json').read_text(encoding="utf-8"));assert result==expected
 print('PASS: two full parents 534/534 placed bytes; actual two 783-byte and one 171-byte children relocation-qualified; data, FDE, CFG, xrefs and byte/extent controls')
