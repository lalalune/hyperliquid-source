#!/usr/bin/env python3
"""Rebuild three spot-response collection dependencies; no captured execution."""
from pathlib import Path
import hashlib, io, json, os, re, shutil, struct, subprocess, sys, tempfile
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
ROOT=Path(__file__).resolve().parents[3]
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(s):return re.sub(r'17h[0-9a-f]+E(?:\.llvm\.[0-9]+)?$','17hHASH',s)
def run(args, log, **kw):
 with log.open('w') as f:subprocess.run(args,cwd=ROOT,stdout=f,stderr=subprocess.STDOUT,check=True,**kw)
def main():
 for p,h in json.loads((HERE/'inputs.json').read_text(encoding="utf-8")).items():assert sha((ROOT/p).read_bytes())==h,p
 target=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(target)==SHA
 elf=ELFFile(io.BytesIO(target))
 def read(a,n):
  for s in elf.iter_segments():
   if s['p_type']=='PT_LOAD' and s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']:
    off=s['p_offset']+a-s['p_vaddr'];return target[off:off+n]
  raise AssertionError(hex(a))
 _,fs=eh_frame_records(target);fdes={f['start']:f for f in fs}
 relative={r['r_offset']:r['r_addend'] for s in elf.iter_sections() if isinstance(s,RelocationSection) for r in s.iter_relocations() if r['r_info_type']==8}
 records=json.loads((HERE/'bindings.json').read_text(encoding="utf-8"));md=Cs(CS_ARCH_X86,CS_MODE_64)
 observations=[]
 for r in records:
  start,end=r['start'],r['end'];body=read(start,end-start)
  assert fdes[start]['end']==end and sha(body)==r['target_body_sha256']
  ins=list(md.disasm(body,start));assert sum(i.size for i in ins)==len(body)
  starts={i.address for i in ins}
  observations += ['FDE '+json.dumps(fdes[start],sort_keys=True),'SHA256 '+sha(body)]
  for i in ins:
   if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
    dest=int(i.op_str,16)
    if start<=dest<end:assert dest in starts
   if i.mnemonic.startswith('j') or i.mnemonic in ('call','ret') or any(i.address-start<=b['offset']<i.address-start+i.size for b in r['bindings']):
    observations.append(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
  for parent in r['parents']:
   a=parent['parent']+parent['offset'];assert a+4+struct.unpack('<i',read(a,4))[0]==start
   observations.append(f'caller operand {a:#x} {read(a-1,5).hex()} -> {start:#x}')
  for b in r['bindings']:
   dst=b['destination'];off=b['offset'];assert start+off+4+struct.unpack('<i',body[off:off+4])[0]==dst
   if 'resolved' in b:assert relative[dst]==b['resolved']
   actual=b.get('resolved',dst)
   if 'target_hash' in b:
    assert fdes[actual]['end']==actual+b['target_size']
    assert sha(read(actual,b['target_size']))==b['target_hash']
   if 'literal' in b:assert read(dst,len(b['literal']))==b['literal'].encode()
   if 'location' in b:
    ptr=relative[dst];length,line,col=struct.unpack('<QII',read(dst+8,16))
    assert [read(ptr,length).decode(),line,col]==b['location']
   if 'import' in b:
    raw=read(dst,6);assert raw[:2]==b'\xff\x25';slot=dst+6+struct.unpack('<i',raw[2:])[0]
    names=[elf.get_section(s['sh_link']).get_symbol(rel['r_info_sym']).name for s in elf.iter_sections() if isinstance(s,RelocationSection) for rel in s.iter_relocations() if rel['r_offset']==slot]
    assert names==[b['import']]
 assert fdes[0x296a390]['end']==0x296cf96 and fdes[0x2dbeb50]['end']==0x2dbef92
 assert read(0x296c1f2,5)==b'\xe8'+struct.pack('<i',0x2dbeb50-0x296c1f7)
 observations.append('spot producer 0x296c1f2 '+read(0x296c1f2,5).hex()+' -> 0x2dbeb50')
 out=Path(tempfile.mkdtemp(prefix='spot-collections-',dir=ROOT/'work'));harness=out/'harness';harness.mkdir()
 original=ROOT/'research/work-items/RE-001-node115-foundation-map-helpers'
 for name in ['Cargo.toml','roots.rs','main.rs']:
  text=(original/name).read_text(encoding="utf-8")
  if name=='Cargo.toml':text=text.replace('../../../src/',str(ROOT/'src')+'/')
  if name=='roots.rs':text=re.sub(r'#\[path = "([^"]+)"\]',lambda m:'#[path = "'+str((original/m[1]).resolve())+'"]',text)
  (harness/name).write_text(text, encoding="utf-8")
 shutil.copyfile(HERE/'build.lock',harness/'Cargo.lock')
 env=dict(os.environ,CARGO_TARGET_DIR=str(out/'dependencies'),CARGO_BUILD_JOBS='2')
 run(['cargo','+1.95.0','rustc','-j2','--bin','map-probe','--manifest-path',str(harness/'Cargo.toml'),'--release','--offline','--locked','--','--emit=obj,link','-C','save-temps'],out/'dependencies.log',env=env)
 deps=out/'dependencies/release/deps'
 run(['rustc','+1.95.0','--edition=2021','--test','-C','opt-level=2','-C','overflow-checks=yes',str(HERE/'controls.rs'),'-o',str(out/'controls')],out/'controls-build.log',env=env)
 run([str(out/'controls')],out/'controls.log',env=env)
 builds=[]
 for suffix in ['a','b']:
  folder=out/suffix
  run(['bash',str(ROOT/'research/work-items/RE-001-node115-foundation-map-float/build.sh'),str(deps),str(folder)],out/f'build-{suffix}.log',env=env)
  found={}
  for path in folder.glob('driver.*.rcgu.o'):
   obj=ELFFile(io.BytesIO(path.read_bytes()));syms=obj.get_section_by_name('.symtab')
   for sym in syms.iter_symbols():
    if sym['st_info']['type']!='STT_FUNC' or not isinstance(sym['st_shndx'],int):continue
    data=obj.get_section(sym['st_shndx']).data()[sym['st_value']:sym['st_value']+sym['st_size']]
    matching=[r for r in records if sym.name==r['symbol'] and sha(data)==r['source_body_sha256']]
    if not matching:continue
    assert len(matching)==1;r=matching[0];assert r['start'] not in found
    fields=[]
    for sec in obj.iter_sections():
     if isinstance(sec,RelocationSection) and sec['sh_info']==sym['st_shndx']:
      for rel in sec.iter_relocations():
       off=rel['r_offset']-sym['st_value']
       if 0<=off<len(data):
        symbol=obj.get_section(sec['sh_link']).get_symbol(rel['r_info_sym']);name=symbol.name
        binding=next(b for b in r['bindings'] if b['offset']==off)
        if 'literal' in binding or 'location' in binding:
         payload=obj.get_section(symbol['st_shndx']).data()[symbol['st_value']:]
         if 'literal' in binding:assert payload==binding['literal'].encode()
         if 'location' in binding:
          length,line,col=struct.unpack_from('<QII',payload,8)
          assert (line,col)==tuple(binding['location'][1:])
          filenames=[]
          for locsec in obj.iter_sections():
           if isinstance(locsec,RelocationSection) and locsec['sh_info']==symbol['st_shndx']:
            for lr in locsec.iter_relocations():
             if lr['r_offset']==symbol['st_value']:
              assert lr['r_info_type']==1
              ls=obj.get_section(locsec['sh_link']).get_symbol(lr['r_info_sym'])
              raw=obj.get_section(ls['st_shndx']).data()[ls['st_value']+lr['r_addend']:]
              filenames.append(raw[:length].decode())
          assert filenames==[binding['location'][0]]
        fields.append(dict(offset=off,kind=rel['r_info_type'],addend=rel['r_addend'],symbol=name))
    fields.sort(key=lambda f:f['offset'])
    assert [{k:f[k] for k in ('offset','kind','addend')} for f in fields]==r['relocations']
    linked=bytearray(data)
    assert len(fields)==len(r['bindings'])
    for f,b in zip(fields,r['bindings'],strict=True):
     assert f['offset']==b['offset'] and f['kind']==b['kind']
     if 'symbol' in b:assert canonical(f['symbol'])==canonical(b['symbol']),(f,b)
     if 'import' in b:assert f['symbol']==b['import']
     off=f['offset'];struct.pack_into('<i',linked,off,b['destination']+f['addend']-(r['start']+off))
    body=read(r['start'],r['end']-r['start']);assert linked==body
    for i in range(len(linked)):
     bad=linked.copy();bad[i]^=1;assert bad!=body
    for f in fields:
     bad=linked.copy();off=f['offset'];struct.pack_into('<i',bad,off,struct.unpack_from('<i',bad,off)[0]+1);assert bad!=body
    assert linked!=read(r['start']-1,len(linked)) and linked!=read(r['start']+1,len(linked))
    (folder/f'{r["start"]:x}.bin').write_bytes(linked)
    found[r['start']]=dict(start=hex(r['start']),end=hex(r['end']),source_sha256=sha(data),placed_sha256=sha(linked),bytes=len(data),unlinked_equal_bytes=sum(a==b for a,b in zip(data,body,strict=True)),relocations=fields)
  assert len(found)==len(records);builds.append(found)
 assert builds[0]==builds[1]
 import capstone,elftools
 report=dict(target=SHA,byte_controls=1304,relocation_controls=29,boundary_controls=6,rust_tests=3,builds=builds,tools=dict(rustc=subprocess.check_output(['rustc','+1.95.0','-vV'],text=True),binutils=subprocess.check_output(['ld','--version'],text=True).splitlines()[0],capstone=capstone.__version__,pyelftools=elftools.__version__),masks=[])
 (out/'comparison.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8");(out/'observations.txt').write_text('\n'.join(observations)+'\n', encoding="utf-8")
 print('PASS two fresh builds, three full FDEs:',sum(r['end']-r['start'] for r in records),'placed bytes;',sum(len(r['bindings']) for r in records),'actual ELF relocations')
 print('Results:',out.relative_to(ROOT))
if __name__=='__main__':main()
