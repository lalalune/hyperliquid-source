#!/usr/bin/env python3
"""MIT. Offline static comparison only; never links or executes a target/probe."""
import hashlib, io, json, struct, subprocess, sys, tempfile
import elftools
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, __version__ as capstone_version
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent; ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from x86_115 import Image
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
A=0x2e8a280; END=0x2e8a2eb
sha=lambda b:hashlib.sha256(b).hexdigest()
def check(ok,msg):
 if not ok: raise ValueError(msg)
def read(im,a,n):return im.blob[im.offset(a):im.offset(a)+n]
def decode(im,a,b):
 cs=Cs(CS_ARCH_X86,CS_MODE_64);cs.detail=True
 ins=list(cs.disasm(read(im,a,b-a),a));check(sum(i.size for i in ins)==b-a,'decode extent');return ins
def line(i):return f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'
def build(d,source):
 d.mkdir(); (d/'model.rs').write_text(source, encoding="utf-8")
 cmd=['rustc','--crate-name','arc_model','--edition=2021','--emit=obj','-C','opt-level=3','-C','overflow-checks=yes',str(d/'model.rs'),'-o',str(d/'model.o')]
 subprocess.run(cmd,check=True,capture_output=True)
 e=ELFFile(io.BytesIO((d/'model.o').read_bytes()));sy=e.get_section_by_name('.symtab')
 candidates=[s for s in sy.iter_symbols() if 'drop_slow' in s.name and s['st_size']]
 check(len(candidates)==1,'one slow drop');s=candidates[0];idx=s['st_shndx'];at=s['st_value'];n=s['st_size']
 body=e.get_section(idx).data()[at:at+n]; rel=[]
 for sec in e.iter_sections():
  if sec['sh_type']=='SHT_RELA' and sec['sh_info']==idx:
   table=e.get_section(sec['sh_link'])
   for r in sec.iter_relocations():
    off=r['r_offset']-at
    if 0<=off<n:
     check(r['r_info_type'] in (4,9) and r['r_addend']==-4,'relocation type')
     rel.append(dict(offset=off,width=4,kind=r['r_info_type'],symbol=table.get_symbol(r['r_info_sym']).name))
 return body,rel

def agrees(b,t,rel):
 mask={i for r in rel for i in range(r['offset'],r['offset']+4)}
 return len(b)==len(t) and all(x==y or i in mask for i,(x,y) in enumerate(zip(b,t)))
def main():
 blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();check(sha(blob)==SHA,'digest');im=Image(blob)
 check(im.exact_fde(A)==(A,END),'target FDE');target=read(im,A,END-A)
 version=subprocess.check_output(['rustc','--version'],text=True).strip();check(version=='rustc 1.95.0 (59807616e 2026-04-14)','rustc')
 src=(P/'model.rs').read_text(encoding="utf-8")
 with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as td:
  d=Path(td);body,rel=build(d/'one',src);body2,rel2=build(d/'two',src)
  check((body,rel)==(body2,rel2),'two builds');check(agrees(body,target,rel),'full function match')
  # Compile independent wrong-layout hypotheses, with their own layout assertions.
  bad_size=src.replace('[u64;10]','[u64;11]').replace('== 144','== 152')
  bad_offset=src.replace('prefix:[u64;4]','prefix:[u64;3]').replace('tail:[u64;10]','tail:[u64;11]').replace('== 32);\n assert!(std::mem::size_of','== 24);\n assert!(std::mem::size_of')
  negatives=[]
  for name,s in [('larger_allocation',bad_size),('earlier_optional_field',bad_offset)]:
   nb,nr=build(d/name,s);check(not agrees(nb,target,nr),'negative accepted')
   negatives.append(dict(name=name,size=len(nb),body_hex=nb.hex(),relocations=nr))
 check([r['offset'] for r in rel]==[19,55,95,103],'mask offsets')
 mask={i for r in rel for i in range(r['offset'],r['offset']+4)}
 mutations=0
 for i in range(len(target)):
  if i not in mask:
   b=bytearray(target);b[i]^=1;check(not agrees(body,b,rel),'byte corruption');mutations+=1
 check(not agrees(body,target[:-1],rel) and not agrees(body,target+b'\0',rel),'extent corruption')
 edges=[]
 expected=[0x2e8ac00,0x64df4a0,0x64df4a0,0x63f0a50]
 for r,want in zip(rel,expected):
  off=r['offset'];dest=A+off+4+struct.unpack_from('<i',target,off)[0];check(dest==want,'target edge')
  resolved=im.relative().get(dest,dest);row=dict(offset=off,destination=hex(dest),resolved=hex(resolved))
  try:
   a,b=im.exact_fde(resolved);row.update(fde=[hex(a),hex(b)],sha256=sha(read(im,a,b-a)))
  except Exception:row['fde']=None
  # A one-bit displacement mutation must fail the exact edge binding.
  changed=bytearray(target);changed[off]^=1
  check(A+off+4+struct.unpack_from('<i',changed,off)[0]!=want,'edge mutation')
  edges.append(row)
 check(im.relative()[0x64dfd80]==A,'caller GOT')
 # Decode whole caller before selecting the pointer-flow instructions.
 ca,cb=im.exact_fde(0x17457f0);ins=decode(im,ca,cb);by={i.address:i for i in ins}
 anchors={0x1745828:'4c8d6b58',0x1745912:'4c89ab18010000',0x1745f12:'488b8318010000',0x1745f19:'488b08',0x1745f1c:'4883c110',0x1746adc:'488b4358',0x1746ae0:'f048ff08',0x1746ae6:'488d7b58',0x1746b38:'488b4b58',0x1746b3c:'f048ff09',0x1746b49:'488d7b58'}
 for a,h in anchors.items():check(by[a].bytes.hex()==h,'caller pointer flow')
 for site,slot in [(0x1745f38,0x64e1408),(0x1746aea,0x64dfd80),(0x1746b4d,0x64dfd80)]:
  i=by[site];check(i.mnemonic=='call' and i.address+i.size+i.operands[0].mem.disp==slot,'caller call')
 check(im.relative()[0x64e1408]==0x2e7c100,'selector GOT')
 check(read(im,0x2e7c141,4).hex()=='83792001','selector config+32 tag')
 witnesses=[]
 for i in ins:
  for o in i.operands:
   if o.type!=X86_OP_MEM or o.mem.base!=X86_REG_RIP:continue
   slot=i.address+i.size+o.mem.disp
   if slot not in im.relative():continue
   try:path,ln,col=im.location(slot,im.relative())
   except Exception:continue
   if path.startswith('z_forks/hyper-fork/'):
    witnesses.append(dict(site=hex(i.address),slot=hex(slot),path=path,line=ln,column=col))
 check(any(w['line']==558 and w['path'].endswith('http.rs') for w in witnesses),'private fork witness')
 check(not any('/z_vendor/hyper/' in w['path'] for w in witnesses),'wrong public owner')
 selector_location=im.location(0x645a110,im.relative())
 check(selector_location==('z_forks/hyper-fork/src/client/connect/http.rs',494,21),'selector private Location')
 check(read(im,0x44be0e,27)==b'\x12two matching urls \xc0\x01 \xc0\x01 \xc0\x00','selector private diagnostic')
 seeds=json.loads((ROOT/'research/catalogue/seed-candidates.json').read_text(encoding="utf-8"));check(seeds['binary_sha256']==SHA,'seed digest')
 # Static arithmetic boundary controls, grounded in compared CMP/LOCK DEC branches.
 # Weak=0 and invalid Option tags are excluded, not advertised as supported inputs.
 boundaries=[dict(option_tag=tag,weak_before=str(w),drop_payload=bool(tag),deallocate=(w==1),on_unwind_deallocate=(w==1)) for tag in [0,1] for w in [1,2,(1<<64)-1]]
 # Confirm a fresh baseline has no registered window covering this FDE.
 reg=json.loads((ROOT/'research/byte-windows.json').read_text(encoding="utf-8"));rows=list(reg['windows'])
 for shard in reg['shards']: rows.extend(json.loads((ROOT/shard).read_text(encoding="utf-8"))['windows'])
 overlaps=[r['id'] for r in rows if r.get('target')=='node115' and r['start']<END and r['end']>A]
 check(not overlaps,'selected gap now registered; review before repeating')
 report=dict(target_sha256=SHA,rustc=version,capstone=capstone_version,pyelftools=elftools.__version__,objdump=subprocess.check_output(['objdump','--version'],text=True).splitlines()[0],seed_items=len(seeds['items']),selector_location=list(selector_location),source_sha256=sha(src.encode()),fde=[hex(A),hex(END)],file_offset=hex(im.offset(A)),target_hex=target.hex(),target_disassembly=[line(i) for i in decode(im,A,END)],compiler_hex=body.hex(),relocations=rel,raw_difference_offsets=[i for i,(a,b) in enumerate(zip(body,target)) if a!=b],non_relocation_bytes=len(body)-len(mask),two_builds_equal=True,edges=edges,negative_compilers=negatives,caller=dict(fde=[hex(ca),hex(cb)],sha256=sha(read(im,ca,cb-ca)),flow=[line(by[a]) for a in sorted(set(anchors)|{0x1745f38,0x1746aea,0x1746b4d})],fork_locations=witnesses),selector_field_instruction=read(im,0x2e7c141,4).hex(),controls=dict(instruction_mutations=mutations,edge_mutations=4,extent_mutations=2,layout_compiler_negatives=2,boundary_cases=boundaries),registered_overlaps=overlaps)
 if '--record' in sys.argv:(P/'observations.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
 else:check(json.loads((P/'observations.json').read_text(encoding="utf-8"))==report,'observations changed')
 print('PASS target',SHA);print('Complete FDE 0x2e8a280..0x2e8a2eb: 107 bytes; 91 non-relocation bytes equal; masks 19,55,95,103 (four bytes each).')
 print('Two builds equal; two wrong-layout compilers rejected; 91 code, four edge, two extent mutations rejected.')
 print('Caller private-fork path and allocation-to-selector/cleanup flow verified. Payload drop, allocator, unwind helper implementations remain open. No captured or generated binary executed.')
if __name__=='__main__':main()
