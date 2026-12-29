#!/usr/bin/env python3
"""MIT. Offline static target comparison plus independently authored Rust tests."""
import hashlib, io, json, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
R=P.parents[2]
sys.path.insert(0,str(R/'tools'))
from fde_extents import eh_frame_records,uleb
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
A,Z=0x3cf0200,0x3cf0287
W=R/'work/w13-erased-owner';W.mkdir(parents=True,exist_ok=True)
def need(x,m):
 if not x: raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args):return subprocess.check_output(args,cwd=R,stderr=subprocess.STDOUT).decode()
def section(path,name):return ELFFile(io.BytesIO(path.read_bytes())).get_section_by_name(name).data()
def main():
 data=(R/'artifacts/node/115/hl-node').read_bytes();need(sha(data)==SHA,'target digest')
 elf=ELFFile(io.BytesIO(data))
 def read(a,n):
  for s in elf.iter_segments():
   if s['p_type']=='PT_LOAD' and s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']:
    o=s['p_offset']+a-s['p_vaddr'];return data[o:o+n]
  raise ValueError('unmapped range')
 f=next(x for x in eh_frame_records(data)[1] if x['start']==A);need(f['end']==Z,'full FDE')
 text=elf.get_section_by_name('.text');need(text['sh_addr']<=A<Z<=text['sh_addr']+text['sh_size'],'text bounds')
 body=read(A,Z-A);md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
 ins=list(md.disasm(body,A));need(sum(i.size for i in ins)==len(body),'complete decode')
 by={i.address:i for i in ins}
 # Independently inspected branch destinations, both returns and unwind edges.
 branches={0x3cf0208:0x3cf024c,0x3cf0216:0x3cf021d,0x3cf0224:0x3cf024c,0x3cf025c:0x3cf027f}
 for site,dest in branches.items():need(by[site].mnemonic=='je' and by[site].operands[0].imm==dest and dest in by,'CFG edge')
 need(by[0x3cf021b].op_str=='rax' and by[0x3cf021b].mnemonic=='call','destructor indirect')
 need(by[0x3cf0282].operands[0].imm==0x63f0a50,'resume edge')
 for site in [0x3cf0246,0x3cf0279]:
  i=by[site];need(i.address+i.size+i.operands[0].mem.disp==0x64df4a0,'shared release GOT')
 slot_contents=int.from_bytes(read(0x64df4a0,8),'little')
 reloc=next(r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64df4a0)
 need(reloc['r_info_type']==8 and reloc['r_info_sym']==0 and reloc['r_addend']==104193584,'release RELATIVE binding')
 allocator=reloc['r_addend']
 # Both release paths reload size/alignment after the destructor. Branch targets
 # differ, while every other instruction in these equal-length slices agrees.
 normal=[i for i in ins if 0x3cf021d<=i.address<0x3cf0241]
 cleanup=[i for i in ins if 0x3cf0255<=i.address<0x3cf0279]
 need(len(normal)==len(cleanup)==11,'release slice length')
 for left,right in zip(normal,cleanup):
  need(left.mnemonic==right.mnemonic,'release path opcode')
  if left.mnemonic!='je':need(bytes(left.bytes)==bytes(right.bytes),'release path operand equality')
 # The selected helper has a cleanup-only LSDA for precisely the indirect drop call.
 table=read(f['lsda'],12);need(table.hex()=='ffff0108180552001d6a0000','LSDA bytes')
 rows=[];pos=4
 while pos<12:
  row=[]
  for _ in range(4):v,pos=uleb(table,pos,12);row.append(v)
  rows.append(row)
 need(rows==[[24,5,82,0],[29,106,0,0]],'cleanup range')
 for off,want in [(23,0),(24,82),(28,82),(29,0),(134,0),(135,0)]:
  got=next((lp for start,n,lp,act in rows if start<=off<start+n),0);need(got==want,'LSDA boundary')
 # Join authenticated predecessor evidence; no inherited interpretation without replay.
 prior=R/'research/work-items/RE-009-i3923-abci-ownership-unwind-staging'
 prior_log=run([sys.executable,'-B',str(prior/'replay.py')]);need('PASS' in prior_log,'caller replay')
 observations=json.loads((prior/'observations.json').read_text(encoding="utf-8"));caller=observations['cleanup_calls'][0]
 need(caller['callee']==A and caller['origin']==['value',0x2758] and caller['second_argument']==['value',0x2760,8],'caller pair')
 builds=[]
 for source in ['owner','boxed']:
  for rep in [1,2]:
   obj=W/f'{source}-{rep}.o'
   run(['rustc','+1.95.0','--edition=2021','--crate-type=lib','-C','opt-level=3','-C','panic=unwind','-C','codegen-units=1','--emit=obj',str(P/f'{source}.rs'),'-o',str(obj)])
  first=section(W/f'{source}-1.o','.text.release_owner');second=section(W/f'{source}-2.o','.text.release_owner')
  need(first==second,'two build body determinism')
  objelf=ELFFile(io.BytesIO((W/f'{source}-1.o').read_bytes()))
  rel=objelf.get_section_by_name('.rela.text.release_owner');sym=objelf.get_section(rel['sh_link'])
  rels=[{'offset':r['r_offset'],'type':r['r_info_type'],'symbol':sym.get_symbol(r['r_info_sym']).name,'addend':r['r_addend']} for r in rel.iter_relocations()]
  need(len(first)==104 and len(body)==135,'record complete unequal extents')
  need(rels[0]=={'offset':72,'type':9,'symbol':'release','addend':-4},'real relocation mask')
  # Diagnostic only: normal-return prefix; explicitly NOT full identity.
  mask=set(range(72,76));keep=[i for i in range(82) if i not in mask]
  need(all(first[i]==body[i] for i in keep),'normal path diagnostic')
  rejected=0
  for k in keep:
   mutant=bytearray(first);mutant[k]^=1
   need(any(mutant[j]!=body[j] for j in keep),'non-relocation corruption');rejected+=1
  # Mutating the displacement is intentionally invisible to prefix comparison;
  # independent target edge validation must reject it.
  edge_rejected=0
  for site in [0x3cf0246,0x3cf0279]:
   i=by[site];mut=bytearray(i.bytes);mut[i.disp_offset]^=1
   mi=list(md.disasm(mut,site))[0]
   need(mi.address+mi.size+mi.operands[0].mem.disp!=0x64df4a0,'edge mutation');edge_rejected+=1
  builds.append({'source':source+'.rs','length':len(first),'sha256':sha(first),'status':'extent-mismatch','relocations':rels,'normal_prefix_bytes':82,'unmasked_prefix_equal':len(keep),'nonrelocation_corruptions_rejected':rejected,'edge_corruptions_rejected':edge_rejected})
 # Test only our Rust candidate with record-only release, never the captured code.
 run(['rustc','+1.95.0','--edition=2021','--test','-C','opt-level=3',str(P/'owner.rs'),'-o',str(W/'owner-tests')])
 tests=run([str(W/'owner-tests'),'--test-threads=1']);need('3 passed; 0 failed' in tests,'Rust controls')
 raw=''.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in ins)
 result={'target':SHA,'fde':f,'body_sha256':sha(body),'capstone':capstone.__version__,'rustc':run(['rustc','+1.95.0','--version']).strip(),'release_got':'0x64df4a0','release_target':hex(allocator),'release_slot_file_value':slot_contents,'release_relocation':dict(reloc.entry),'caller_site':hex(caller['site']),'caller_offsets':['0x2758','0x2760'],'lsda_bytes':table.hex(),'lsda_rows':rows,'builds':builds,'rust_tests':tests,'caller_replay':prior_log.strip(),'boundary_controls':6,'dependencies':{str(q.relative_to(R)):sha(q.read_bytes()) for q in [R/'tools/fde_extents.py',R/'tools/elf_index.py',prior/'replay.py',prior/'observations.json']}}
 if '--record' in sys.argv:
  (P/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(P/'instructions.tsv').write_text(raw, encoding="utf-8")
 else:
  old=json.loads((P/'observations.json').read_text(encoding="utf-8"))
  # Test harness elapsed time is not a deterministic observation.
  result.pop('rust_tests');old.pop('rust_tests')
  need(result==old,'record drift');need(raw==(P/'instructions.tsv').read_text(encoding="utf-8"),'raw drift')
 print(json.dumps({'status':'PASS','full_function_comparisons':'2 extent mismatches: 104 vs 135 bytes','diagnostic_prefix':'78/78 non-relocation bytes, NOT full identity','rust_tests':3,'allocation_cases':135,'caller_pair_verified':True}))
if __name__=='__main__':main()
