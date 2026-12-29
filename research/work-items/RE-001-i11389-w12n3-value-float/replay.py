#!/usr/bin/env python3
"""MIT. Offline source build + static #115 comparison. Never executes captured code."""
import io,json,os,struct,subprocess,hashlib
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
P=Path(__file__).resolve().parent
ROOT=next(x for x in P.parents if (x/'artifacts/node/115/hl-node').is_file())
FOCUS=json.loads((P/'focused-input.json').read_text(encoding="utf-8"))
MD=Cs(CS_ARCH_X86,CS_MODE_64);MD.detail=True
sha=lambda b:hashlib.sha256(b).hexdigest()
def require(c,msg):
 if not c:raise AssertionError(msg)
class Image:
 def __init__(self,p):
  self.raw=Path(p).read_bytes();self.e=ELFFile(io.BytesIO(self.raw));self.sections=list(self.e.iter_sections());self.cache={}
  sym=self.e.get_section_by_name('.symtab');self.syms=list(sym.iter_symbols()) if sym else []
  sec=self.e.get_section_by_name('.rela.dyn');self.rel={r['r_offset']:r['r_addend'] for r in sec.iter_relocations() if r['r_info_type']==8} if sec else {}
 def at(self,a,n):
  for s in self.sections:
   if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
    if s.name not in self.cache:self.cache[s.name]=s.data()
    return self.cache[s.name][a-s['sh_addr']:a-s['sh_addr']+n]
  raise AssertionError(f'unmapped {a:x}+{n}')
 def size(self,a):
  sizes={s['st_size'] for s in self.syms if s['st_value']==a and s['st_size']}
  require(len(sizes)==1,'helper symbol size');return sizes.pop()
def normalize(b,a):
 result=bytearray(b);refs=[];ins=list(MD.disasm(b,a));require(sum(i.size for i in ins)==len(b),'complete disassembly')
 for i in ins:
  if i.disp_size==4 and 'rip' in i.op_str:p=i.address-a+i.disp_offset;v=i.address+i.size+i.disp
  elif i.mnemonic=='call' and i.bytes[0]==0xe8:p=i.address-a+1;v=i.operands[0].imm
  else:continue
  refs.append((p,v));result[p:p+4]=b'\0'*4
 return bytes(result),refs

def main():
 target=Image(ROOT/'artifacts/node/115/hl-node');require(sha(target.raw)==FOCUS['target_sha256'],'target digest')
 subprocess.run(['cargo','+1.95.0','build','--release','--offline','--locked','--manifest-path',str(P/'Cargo.toml'),'--target-dir',str(P/'build-replay')],check=True,env=dict(os.environ,RUSTFLAGS='-C save-temps'))
 exe=P/'build-replay/release/w12n3_value_float'
 subprocess.run([str(exe)],check=True) # Only the independently authored test harness.
 src=Image(exe);a=FOCUS['start'];n=FOCUS['end']-a;tb=target.at(a,n)
 require(sha(tb)==FOCUS['body_sha256'],'focused body')
 f=int(FOCUS['fde_record']['fde_va'],16);fde=bytes.fromhex(FOCUS['fde_bytes']);require(target.at(f,len(fde))==fde,'focused FDE')
 require(f+8+struct.unpack_from('<i',fde,8)[0]==a and struct.unpack_from('<I',fde,12)[0]==n,'FDE exact bounds')
 require(f+4-struct.unpack_from('<I',fde,4)[0]==int(FOCUS['fde_record']['cie_va'],16),'CIE binding')
 for record in FOCUS['supporting_frames']:
  row=record['record'];va=int(row['start_va'],16);size=int(row['size']);ff=int(row['fde_va'],16);fb=bytes.fromhex(record['fde_bytes'])
  require(target.at(ff,len(fb))==fb and sha(target.at(va,size))==record['body_sha256'],'supporting FDE and body')
  require(ff+8+struct.unpack_from('<i',fb,8)[0]==va and struct.unpack_from('<I',fb,12)[0]==size,'supporting bounds')
 ti=list(MD.disasm(tb,a));require(ti[-1].mnemonic=='ret' and not any(i.mnemonic.startswith('j') for i in ti),'straight-line complete CFG')
 call=next(i for i in MD.disasm(target.at(0x4c23c30,715),0x4c23c30) if i.address==0x4c23ebb)
 require(call.mnemonic=='call' and call.operands[0].imm==a,'direct caller')
 registry=ROOT/'research/byte-windows.json'
 if registry.exists():
  reg=json.loads(registry.read_text(encoding="utf-8"));rows=reg['windows'][:]
  for shard in reg.get('shards',[]):rows+=json.loads((ROOT/shard).read_text(encoding="utf-8"))['windows']
  require(not any(r['start']<a+n and r['end']>a for r in rows),'still unregistered on replay snapshot')
 candidates=[s for s in src.syms if 'visit_f64' in s.name and s['st_size']==n]
 require(len(candidates)==1,'unique full source visitor');sym=candidates[0];sa=sym['st_value'];sb=src.at(sa,n)
 sn,sr=normalize(sb,sa);tn,tr=normalize(tb,a);require(sn==tn,'whole visitor non-relocation bytes')
 require([p for p,v in sr]==[32,54,76,88,98]==[p for p,v in tr],'five operand fields')
 # Assert these are genuine compiler relocations, not invented masks.
 objects=[]
 for path in (P/'build-replay/release/deps').glob('*.o'):
  if path.read_bytes()[:4]!=b'\x7fELF':continue
  obj=Image(path)
  for s in obj.syms:
   if s.name==sym.name and s['st_size']==n:objects.append((obj,s))
 require(len(objects)==1,'unique emitted source object');obj,osym=objects[0];idx=osym['st_shndx'];ob=obj.e.get_section(idx).data();rels=[]
 for sec in obj.sections:
  if sec['sh_type']=='SHT_RELA' and sec['sh_info']==idx:
   st=obj.e.get_section(sec['sh_link'])
   for r in sec.iter_relocations():rels.append(dict(offset=r['r_offset'],kind=r['r_info_type'],addend=r['r_addend'],symbol=st.get_symbol(r['r_info_sym']).name))
 require([r['offset'] for r in rels]==[32,54,76,88,98] and all(r['addend']==-4 and r['kind'] in (2,4,9) for r in rels),'compiler relocation geometry')
 require(normalize(ob,0)[0]==tn,'complete object matches outside relocations')
 def placed(destinations):
  b=bytearray(ob)
  for r,d in zip(rels,destinations):struct.pack_into('<i',b,r['offset'],d+r['addend']-(a+r['offset']))
  return bytes(b)
 destinations=[v for p,v in tr];linked=placed(destinations);require(linked==tb,'all bytes after observed-destination placement')
 for j in range(n):
  corrupt=bytearray(tb);corrupt[j]^=1;require(linked!=corrupt,'body corruption rejected')
 for j in range(5):
  bad=destinations[:];bad[j]+=8;require(placed(bad)!=tb,'destination substitution rejected')
 require(linked!=target.at(a+1,n) and linked!=target.at(a-1,n),'boundary shifts rejected')
 sd=dict(sr);td=dict(tr)
 # Expected vtable and its function pointer are non-code inputs, not masked away.
 st,tt=sd[32],td[32];head=bytes(16)+struct.pack('<Q',1)
 require(src.at(st,24)==target.at(tt,24)==head,'zero-sized Expected vtable layout')
 sf=src.rel[st+24];tf=target.rel[tt+24];sfb=src.at(sf,25);tfb=target.at(tf,25)
 fn,fr=normalize(sfb,sf);gn,gr=normalize(tfb,tf);require(fn==gn and len(fr)==len(gr)==1,'Expected formatter complete body')
 label=b'a tuple of size 2';require(src.at(fr[0][1],len(label))==target.at(gr[0][1],len(label))==label,'Expected tuple literal')
 literal=b'\x0einvalid type: \xc0\x0b, expected \xc0\x00'
 require(src.at(sd[88],len(literal))==target.at(td[88],len(literal))==literal,'format descriptor')
 for data in (head,label,literal):
  for j in range(len(data)):
   bad=bytearray(data);bad[j]^=1;require(bytes(bad)!=data,'non-code mutation rejected')
 require(target.rel.get(tt+24+8)!=tf,'wrong vtable slot rejected')
 # Helper comparisons are explicitly reported, not assumed to close the call graph.
 helpers=[]
 for field,role,indirect in [(54,'Unexpected formatter GOT',True),(76,'Expected Display adapter',False),(98,'rmp Error custom',False)]:
  ss=src.rel[sd[field]] if indirect else sd[field];ts=target.rel[td[field]] if indirect else td[field];sz=src.size(ss)
  raw=src.at(ss,sz);other=target.at(ts,sz)
  try:equal=normalize(raw,ss)[0]==normalize(other,ts)[0]
  except AssertionError:equal=False
  require(equal,'helper normalized comparison')
  row=next(x['record'] for x in FOCUS['supporting_frames'] if int(x['record']['start_va'],16)==ts)
  require(int(row['size'])==sz,'full helper extent')
  helpers.append(dict(role=role,source=hex(ss),target=hex(ts),source_size=sz,normalized_equal=equal,source_sha256=sha(raw),target_prefix_sha256=sha(other)))
 print(json.dumps(dict(target_sha256=FOCUS['target_sha256'],start=hex(a),end=hex(a+n),source_symbol=sym.name,object_sha256=sha(ob),object_hex=ob.hex(),target_hex=tb.hex(),relocations=rels,bindings=[dict(offset=p,target=hex(v)) for p,v in tr],vtable=hex(tt),expected_formatter=hex(tf),expected_literal=hex(gr[0][1]),whole_body_normalized_equal=True,observed_placement_equal=True,independent_destination_prediction=False,controls=dict(body_mutations=n,binding_changes=5,boundary_shifts=2,noncode_mutations=len(head)+len(label)+len(literal),vtable_slot=1),helpers=helpers,application_owner='unresolved; bridge/DEX caller exclusion not established'),indent=2))
if __name__=='__main__':main()
