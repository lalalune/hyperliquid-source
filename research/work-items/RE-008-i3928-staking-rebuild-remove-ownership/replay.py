#!/usr/bin/env python3
"""Offline source builds and static comparisons; never executes the captured ELF."""
import copy, hashlib, importlib.util, io, json, os, shutil, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FLAGS=['--edition=2021','--crate-type=rlib','--crate-name=staking_remove','-Copt-level=3','-Coverflow-checks=yes','--emit=obj']
PLAN={0x4562190:(218,0x4575f60,[169]),0x4562050:(308,0x4577ce0,[223]),0x4575f60:(758,0x64df568,[135,168,216,302,391,515,560,621,696]),0x4577ce0:(566,0x64df568,[113,135,161,228,301,398,424,463,515])}
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args,cwd=None):
 p=subprocess.run(args,cwd=cwd,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
 assert p.returncode==0,(args,p.stdout)
 return p.stdout

def functions(path):
 e=ELFFile(io.BytesIO(path.read_bytes()));sy=e.get_section_by_name('.symtab');out={}
 for s in sy.iter_symbols():
  if s['st_info']['type']!='STT_FUNC':continue
  sec=e.get_section(s['st_shndx']);rels=e.get_section_by_name('.rela'+sec.name);rr=[]
  for r in rels.iter_relocations() if rels else []:
   dest=sy.get_symbol(r['r_info_sym']);name=dest.name
   if dest['st_info']['type']=='STT_SECTION':
    # Resolve the actual local section relocation to its defining function.
    matches=[t.name for t in sy.iter_symbols() if t['st_info']['type']=='STT_FUNC' and t['st_shndx']==dest['st_shndx'] and t['st_value']==0]
    assert len(matches)==1;name=matches[0]
   rr.append(dict(offset=r['r_offset'],kind=r['r_info_type'],addend=r['r_addend'],symbol=name))
  assert s['st_value']==0 and s['st_size']==sec['sh_size']
  out[s.name]=(sec.data(),rr)
 return out

def compare(code,rels,target,start,names):
 size,dest,offsets=PLAN[start];assert len(code)==len(target)==size
 assert [r['offset'] for r in rels]==offsets
 masks=set()
 for r in rels:
  at=r['offset'];kind=4 if start in (0x4562190,0x4562050) else 9
  assert (r['kind'],r['addend'])==(kind,-4)
  assert r['symbol']==(names[dest] if kind==4 else 'memmove')
  assert start+at+4+struct.unpack_from('<i',target,at)[0]==dest
  masks.update(range(at,at+4))
 assert all(a==b for i,(a,b) in enumerate(zip(code,target)) if i not in masks)
 return masks

def rejected(fn):
 try:fn()
 except (AssertionError,KeyError):return
 raise AssertionError('corruption survived')

def main():
 inputs=json.loads((HERE/'inputs.json').read_text(encoding="utf-8"))
 for path,digest in inputs.items():assert sha((ROOT/path).read_bytes())==digest,path
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==SHA
 elf=ELFFile(io.BytesIO(data));segments=[s for s in elf.iter_segments() if s['p_type']=='PT_LOAD']
 def read(va,size):
  for s in segments:
   if s['p_vaddr']<=va and va+size<=s['p_vaddr']+s['p_filesz']:
    offset=s['p_offset']+va-s['p_vaddr'];return data[offset:offset+size]
  raise AssertionError(hex(va))
 sys.path.insert(0,str(ROOT/'tools'))
 from fde_extents import fde_extents
 allf={r['start']:r for r in fde_extents(data)[1]}
 for start,(size,_,_) in PLAN.items():assert allf[start]['end']==start+size
 assert allf[0x3c3d480]['end']==0x3c3f412
 md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
 caller=list(md.disasm(read(0x3c3d480,0x3c3f412-0x3c3d480),0x3c3d480))
 assert sum(i.size for i in caller)==0x3c3f412-0x3c3d480
 xrefs=[]
 for site,dest in [(0x3c3e5d7,0x4562190),(0x3c3e2b9,0x4562050)]:
  i=next(i for i in caller if i.address==site)
  assert i.mnemonic=='call' and int(i.op_str,16)==dest
  xrefs.append(dict(site=hex(site),target=hex(dest),bytes=i.bytes.hex()))
 rela=elf.get_section_by_name('.rela.dyn');dynsym=elf.get_section(rela['sh_link'])
 imp=[r for r in rela.iter_relocations() if r['r_offset']==0x64df568]
 assert len(imp)==1 and imp[0]['r_info_type']==6 and dynsym.get_symbol(imp[0]['r_info_sym']).name=='memmove'
 compiler=run(['rustc','+1.95.0','-vV']);assert compiler.startswith('rustc 1.95.0 ')
 work=ROOT/'work/w36-remove-ownership';work.mkdir(parents=True,exist_ok=True)
 reports=[];logs=[]
 with tempfile.TemporaryDirectory(dir=work) as tmp:
  tmp=Path(tmp)
  for build in range(2):
   folder=tmp/str(build);folder.mkdir()
   for file in ['candidate.rs','checks.rs']:shutil.copyfile(HERE/file,folder/file)
   run(['rustc','+1.95.0',*FLAGS,'candidate.rs','-o','probe.o'],folder)
   funcs=functions(folder/'probe.o');names={}
   for start,token in [(0x4562190,'remove_row48'),(0x4562050,'remove_row112')]:
    hits=[n for n in funcs if token in n];assert len(hits)==1;names[start]=hits[0]
    names[PLAN[start][1]]=funcs[hits[0]][1][0]['symbol']
   assert len(names)==4 and len(funcs)==4
   records=[];controls=0;raw=[]
   for start in sorted(PLAN):
    code,rels=funcs[names[start]];target=read(start,PLAN[start][0]);mask=compare(code,rels,target,start,names)
    ins=list(md.disasm(target,start));assert sum(i.size for i in ins)==len(target)
    boundaries={i.address for i in ins};edges=[]
    for i in ins:
     if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
      assert int(i.op_str,16) in boundaries;edges.append([hex(i.address),i.op_str])
     if 'rip' in i.op_str or i.mnemonic in ('call','jmp'):
      raw.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}')
    for i in range(len(code)):
     if i in mask:continue
     b=bytearray(code);b[i]^=1;rejected(lambda:compare(b,rels,target,start,names));controls+=1
    for j,r in enumerate(rels):
     b=bytearray(target);b[r['offset']]^=1;rejected(lambda:compare(code,rels,b,start,names));controls+=1
     rr=copy.deepcopy(rels);rr[j]['addend']=0;rejected(lambda:compare(code,rr,target,start,names));controls+=1
     rr=copy.deepcopy(rels);rr[j]['symbol']='unproved_wrapper';rejected(lambda:compare(code,rr,target,start,names));controls+=1
    records.append(dict(start=hex(start),end=hex(start+len(code)),symbol=names[start],compiled_hex=code.hex(),target_sha256=sha(target),compiled_sha256=sha(code),bytes=len(code),raw_equal_bytes=sum(a==b for a,b in zip(code,target)),nonrelocation_equal_bytes=len(code)-len(mask),relocations=rels,cfg_edges=edges,fde=allf[start]))
   run(['rustc','+1.95.0','--edition=2021','--test','-Copt-level=3','checks.rs','-o','checks'],folder)
   log=run([str(folder/'checks'),'--nocapture','--test-threads=1']);logs.append(log)
   # Same builds' tests exercise real owned payloads; only compiler-produced code runs.
   reports.append(dict(target_sha256=SHA,compiler=compiler,flags=FLAGS,records=records,xrefs=xrefs,memmove_import=dict(slot='0x64df568',kind='R_X86_64_GLOB_DAT',symbol='memmove'),controls_rejected=controls))
  assert reports[0]==reports[1]
  folder=tmp/'mutation';folder.mkdir();original=(HERE/'candidate.rs').read_text(encoding="utf-8")
  for label,old,new in [('wrong-index','d.remove(i)','d.remove(0)'),('unordered-remove','d.remove(i)','d.swap_remove_back(i)')]:
   assert original.count(old)==2
   (folder/'candidate.rs').write_text(original.replace(old,new), encoding="utf-8");shutil.copyfile(HERE/'checks.rs',folder/'checks.rs')
   run(['rustc','+1.95.0','--edition=2021','--test','-Copt-level=3','checks.rs','-o','checks'],folder)
   p=subprocess.run([str(folder/'checks'),'--nocapture','--test-threads=1'],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
   assert p.returncode==101,(label,p.stdout);logs.append(label+' rejected, exit 101\n'+p.stdout)
  # A different row shape must fail the complete body comparison, never trim it.
  (folder/'candidate.rs').write_text(original.replace('pub flag: bool','pub flag: u8'), encoding="utf-8")
  run(['rustc','+1.95.0',*FLAGS,'candidate.rs','-o','probe.o'],folder)
  altered=functions(folder/'probe.o');n=next(n for n in altered if 'remove_row48' in n)
  rejected(lambda:compare(*altered[n],read(0x4562190,218),0x4562190,names));logs.append('lost-bool-niche object rejected\n')
 result=reports[0];result['source_controls']=['wrong-index: exit 101','unordered-remove: exit 101','lost-bool-niche: rejected full function comparison']
 result['test_metrics']=next(l for l in logs[0].splitlines() if 'cases=' in l).split('cases=')[1]
 output=json.dumps(result,indent=2)+'\n';(work/'comparison.json').write_text(output, encoding="utf-8")
 (work/'offline.log').write_text(json.dumps(logs,indent=2)+'\n', encoding="utf-8");(work/'original.tsv').write_text('\n'.join(raw)+'\n', encoding="utf-8")
 if '--record' in sys.argv:
  for name in ['comparison.json','offline.log','original.tsv']:shutil.copyfile(work/name,HERE/name)
 else:
  assert (HERE/'comparison.json').read_text(encoding="utf-8")==output,'comparison drift'
  assert (HERE/'original.tsv').read_bytes()==(work/'original.tsv').read_bytes(),'original witness drift'
 print('PASS: four complete functions, 1850 bytes / 1770 nonrelocation bytes; 20 relocation fields; '+str(result['controls_rejected'])+' static controls; '+result['test_metrics'])
if __name__=='__main__':main()
