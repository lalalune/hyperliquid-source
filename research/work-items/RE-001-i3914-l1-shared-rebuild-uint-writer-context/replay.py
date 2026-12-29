#!/usr/bin/env python3
"""Build authored code, inspect the captured ELF as data; never execute it."""
import argparse, hashlib, io, json, os, re, shutil, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
R=P.parents[2]
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x3d517e0,0x3d51a52
DEST={0x3d51d10:'fixed-u16',0x3d51f40:'fixed-u32',0x3d520d0:'fixed-u64',0x43bd550:'finish_grow',0x43bd910:'reserve'}
def sha(b):return hashlib.sha256(b).hexdigest()
def require(v,msg):
 if not v:raise AssertionError(msg)
def run(argv,**kw):return subprocess.run(argv,check=True,**kw)
def symbol(n):
 n=subprocess.check_output(['c++filt',n],text=True).strip()
 return re.sub(r'::h[0-9a-f]{16}(?:\.llvm\.\d+)?','',n)
def source_object(build):
 matches=[]
 for p in sorted((build/'release/deps').glob('uint_native*.o')):
  data=p.read_bytes()
  if data[:4]!=b'\x7fELF':continue
  e=ELFFile(io.BytesIO(data));tab=e.get_section_by_name('.symtab')
  if tab is None:continue
  for s in tab.iter_symbols():
   if s.name!='encode_uint' or not s['st_size']:continue
   sec=e.get_section(s['st_shndx']);start=s['st_value'];size=s['st_size']
   body=sec.data()[start:start+size];rels=[]
   for rs in e.iter_sections():
    if rs['sh_type']!='SHT_RELA' or rs['sh_info']!=s['st_shndx']:continue
    st=e.get_section(rs['sh_link'])
    for rel in rs.iter_relocations():
     off=rel['r_offset']-start
     if 0<=off<size:
      ref=st.get_symbol(rel['r_info_sym']);name=ref.name
      if ref['st_info']['type']=='STT_SECTION':
       names=[x.name for x in st.iter_symbols() if x['st_info']['type']=='STT_FUNC' and x['st_shndx']==ref['st_shndx'] and x['st_value']==rel['r_addend']+4]
       require(len(names)==1,'resolve compiler section relocation');name=names[0]
      require(name,'named relocation destination')
      rels.append(dict(offset=off,kind=rel['r_info_type'],addend=rel['r_addend'],symbol=symbol(name)))
   matches.append((body,rels))
 require(len(matches)==1,'unique full compiler function')
 return matches[0]
def decoded(body,start):
 md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
 ins=list(md.disasm(body,start));require(sum(i.size for i in ins)==len(body),'complete decode')
 bounds={i.address for i in ins};branches=[];calls=[]
 for i in ins:
  if i.group(capstone.CS_GRP_JUMP):
   require(i.operands[0].type==capstone.x86.X86_OP_IMM,'direct CFG edge')
   dest=i.operands[0].imm;require(dest in bounds,'internal CFG edge');branches.append([i.address-start,dest-start])
  if i.mnemonic=='call':
   op=i.operands[0]
   if op.type==capstone.x86.X86_OP_IMM:calls.append(dict(offset=i.address-start,destination=op.imm))
   else:
    require(op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP,'RIP indirect call')
    calls.append(dict(offset=i.address-start,destination=None,slot=i.address+i.size+op.mem.disp))
 return ins,branches,calls
def certify(data,source,rels,ends):
 require(sha(data)==DIGEST,'target digest')
 require(ends.get(START)==END,'target FDE')
 e=ELFFile(io.BytesIO(data));text=e.get_section_by_name('.text')
 def read(a,n):
  require(text['sh_addr']<=a and a+n<=text['sh_addr']+text['sh_size'],'text range')
  k=text['sh_offset']+a-text['sh_addr'];return data[k:k+n]
 target=read(START,END-START)
 ins,branches,calls=decoded(target,START)
 require(set(c['destination'] for c in calls)==set(DEST),'target callees')
 srcins,srcbranches,srccalls=decoded(source,0)
 for rel in rels:
  require(rel['kind']==4 and rel['addend']==-4,'PLT32 relocation shape')
  require(any(i.mnemonic=='call' and i.address+1==rel['offset'] for i in srcins),'relocation covers call operand')
 require(len(rels)==len(srccalls),'all compiler calls have relocations')
 xrefs=[]
 for start,wanted in [(0x41d2670,START),(0x41d4eb0,0x41d2670),(0x41d4b30,0x41d2670)]:
  raw=read(start,ends[start]-start);ii,_,cc=decoded(raw,start)
  sites=[hex(start+c['offset']) for c in cc if c['destination']==wanted]
  require(sites,'focused ID serializer xref')
  xrefs.append(dict(start=hex(start),end=hex(ends[start]),sha256=sha(raw),callee=hex(wanted),sites=sites))
 row=dict(target_sha256=DIGEST,start=hex(START),end=hex(END),target_length=len(target),target_body_sha256=sha(target),target_hex=target.hex(),target_branches=branches,target_calls=[dict(offset=c['offset'],destination=hex(c['destination']),role=DEST[c['destination']]) for c in calls],source_length=len(source),source_body_sha256=sha(source),source_hex=source.hex(),source_relocations=rels,source_branches=srcbranches,xrefs=xrefs,status='extent-mismatch',normalization_masks=[],aligned_byte_credit=0)
 require(len(source)!=len(target),'retained extent mismatch')
 return row,ins

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--record',action='store_true');args=ap.parse_args()
 inputs=json.loads((P/'inputs.json').read_text(encoding="utf-8"))
 for f,h in inputs['files'].items():require(sha((R/f).read_bytes())==h,'input hash '+f)
 version=subprocess.check_output(['rustc','--version'],text=True).strip();require(version.startswith('rustc 1.95.0 '),'pinned compiler')
 sys.path.insert(0,str(R/'tools'));from elf_index import sections;from fde_extents import eh_frame_records
 data=(R/'artifacts/node/115/hl-node').read_bytes();require(sha(data)==DIGEST,'target digest')
 ends={r['start']:r['end'] for r in eh_frame_records(data,sections(data))[1]}
 build=Path(os.environ.get('UINT_CONTEXT_BUILD_DIR',R/'work/w40-uint-context')).resolve();build.mkdir(parents=True,exist_ok=True)
 env=dict(os.environ,CARGO_BUILD_JOBS='2',RUSTFLAGS='-C save-temps')
 manifest=str(P/'harness/Cargo.toml')
 for profile in [[],['--release']]:
  with (build/('test-release.log' if profile else 'test-debug.log')).open('w') as out:
   run(['cargo','test','--offline','--locked','-j2','--manifest-path',manifest,'--target-dir',str(build/'tests'),*profile],cwd=R,env=env,stdout=out,stderr=subprocess.STDOUT)
 with (build/'build.log').open('w') as out:
  run(['cargo','build','--release','--offline','--locked','-j2','--manifest-path',manifest,'--target-dir',str(build/'native')],cwd=R,env=env,stdout=out,stderr=subprocess.STDOUT)
 source,rels=source_object(build/'native');row,ins=certify(data,source,rels,ends)
 if args.record:
  (P/'records.json').write_text(json.dumps(row,indent=2)+'\n', encoding="utf-8")
  keep=[i for i in ins if i.mnemonic=='call' or i.address in {0x3d517f0,0x3d51810,0x3d5183c,0x3d5185b,0x3d51891,0x3d51925,0x3d5194f,0x3d519ca}]
  (P/'observations.asm').write_text('\n'.join(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in keep)+'\n', encoding="utf-8")
 else:require(row==json.loads((P/'records.json').read_text(encoding="utf-8")),'fresh compiler/target records')
 # Evidence-corruption controls do not run captured instructions.
 saved=json.loads((P/'records.json').read_text(encoding="utf-8"))
 def compare(r):require(r==row,'records')
 controls=[]
 import copy
 for key,value in [('target_body_sha256','0'*64),('end',hex(END+1)),('source_hex',('00' if source[0] else '01')+source[1:].hex()),('source_length',len(source)+1),('source_relocations',rels[1:]),('normalization_masks',[[0,4]])]:
  bad=copy.deepcopy(saved);bad[key]=value
  try:compare(bad)
  except AssertionError:controls.append(key)
  else:raise AssertionError('accepted corruption '+key)
 bad=copy.deepcopy(saved);bad['target_calls'][0]['destination']='0x3d51f40'
 try:compare(bad)
 except AssertionError:controls.append('callee binding')
 else:raise AssertionError('accepted wrong callee')
 # Exercise parser/comparator preconditions, independently of saved-record equality.
 structural=[('target digest',lambda:certify(data[:-1],source,rels,ends)),('target FDE',lambda:certify(data,source,rels,ends | {START:END+1})),('all compiler calls',lambda:certify(data,source,rels[1:],ends))]
 for expected,operation in structural:
  try:operation()
  except AssertionError as error:require(expected in str(error),'specific structural rejection')
  else:raise AssertionError('accepted structural corruption '+expected)
 # Independently compiled source corruptions must fail tests, not compilation.
 edits=[('n < 256','n < 255'),('n < 65536','n < 65535'),('n < 4294967296','n < 4294967295'),('Ok(Marker::U16)','Ok(Marker::U32)')]
 for number,(before,after) in enumerate(edits):
  root=build/'mutants'/str(number);packet=root/'research/work-items'/P.name
  shutil.copytree(P,packet,dirs_exist_ok=True)
  for package in inputs['packages']:
   link=root/package;link.parent.mkdir(parents=True,exist_ok=True)
   if not link.exists():link.symlink_to(R/package,target_is_directory=True)
  file=packet/'harness/src/lib.rs';original=file.read_text(encoding="utf-8");require(original.count(before)==1,'mutation anchor')
  file.write_text(original.replace(before,after), encoding="utf-8")
  log=build/f'mutant-{number}.log'
  with log.open('w') as out:
   result=subprocess.run(['cargo','test','--offline','--locked','-j2','--test','encoding','--manifest-path',str(packet/'harness/Cargo.toml'),'--target-dir',str(build/'mutation-target')],cwd=root,env=env,stdout=out,stderr=subprocess.STDOUT)
  output=log.read_text(encoding="utf-8")
  require(result.returncode!=0 and 'exhaustive_u16_and_width_boundaries ... FAILED' in output and 'test result: FAILED' in output,'compiled semantic mutant rejected')
 print(f'PASS: target {len(bytes.fromhex(row["target_hex"]))} bytes, compiler {len(source)} bytes; EXTENT MISMATCH, zero masks/credit')
 print(f'PASS: debug/release four tests each; {len(controls)} record-corruption controls; full target digest/FDE/CFG/xrefs')
 print('PASS: three structural corruptions rejected; four compiled semantic mutants failed boundary tests')
 print('OPEN: native helper ABI and allocation refusal in concrete candidate; no node execution or identity claim')
if __name__=='__main__':main()
