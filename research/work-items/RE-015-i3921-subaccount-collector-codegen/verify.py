#!/usr/bin/env python3
"""Rebuild three unmatched collector candidates; never patch or normalize bytes. MIT."""
import argparse, hashlib, io, json, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x234e4a0,0x234e5ed
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
def _strict_object_pairs_211_2004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def digest(b): return hashlib.sha256(b).hexdigest()
def run(cmd,success=True):
 p=subprocess.run(cmd,cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
 assert (p.returncode==0)==success,p.stdout
 return p.stdout

def object_record(path):
 elf=ELFFile(io.BytesIO(path.read_bytes()))
 syms=elf.get_section_by_name('.symtab')
 matches=[s for s in syms.iter_symbols() if 'collect_rows' in s.name and s['st_info']['type']=='STT_FUNC']
 assert len(matches)==1
 s=matches[0]; section=elf.get_section(s['st_shndx']); off=s['st_value']; size=s['st_size']
 body=section.data()[off:off+size]; rels=[]
 for sec in elf.iter_sections():
  if isinstance(sec,RelocationSection) and sec['sh_info']==s['st_shndx']:
   table=elf.get_section(sec['sh_link'])
   for r in sec.iter_relocations():
    if off<=r['r_offset']<off+size:
     sym=table.get_symbol(r['r_info_sym']); name=sym.name
     if not name and isinstance(sym['st_shndx'],int): name=elf.get_section(sym['st_shndx']).name
     rels.append(dict(offset=r['r_offset']-off,type=r['r_info_type'],symbol=name,addend=r['r_addend']))
 return dict(size=size,sha256=digest(body),body_hex=body.hex(),relocations=rels,matched=False)

def check_native(body):
 rows=list(MD.disasm(body,START)); ins={i.address:(i.mnemonic,i.op_str) for i in rows}
 assert sum(i.size for i in rows)==END-START
 for addr,want in {
  0x234e4c1:('shr','r13, 6'),0x234e4c5:('imul','r12, r13, 0x158'),
  0x234e54c:('call','0x2cfa630'),0x234e565:('add','r14, 0x40'),
  0x234e569:('add','r15, 0x158'),0x234e57e:('mov','r15d, 8'),
  0x234e5da:('call','0x2313690')}.items(): assert ins[addr]==want,hex(addr)
 return '\n'.join(f'{i.address:#x} {bytes(i.bytes).hex()} {i.mnemonic} {i.op_str}' for i in rows)+'\n'

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--rebuild',action='store_true');parser.add_argument('--record',action='store_true');args=parser.parse_args()
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert digest(data)==SHA
 elf=ELFFile(io.BytesIO(data)); text=elf.get_section_by_name('.text');o=START-text['sh_addr'];body=text.data()[o:o+END-START]
 fde=next(r for r in eh_frame_records(data)[1] if r['start']==START);assert fde['end']==END
 dis=check_native(body)
 for addr,idx,value in [(0x234e565,3,32),(0x234e569,3,80),(0x234e57e,2,16),(0x234e54c,1,0)]:
  b=bytearray(body);b[addr-START+idx]=value
  try:check_native(bytes(b))
  except (AssertionError,KeyError): print('REJECT native operand',hex(addr))
  else:raise AssertionError('mutation accepted')
 print('target',SHA,'FDE',hex(START),len(body))
 source=(HERE/'candidate.rs').read_text()
 records=dict(target_sha256=SHA,fde=fde,target_body_sha256=digest(body),compiler=run(['rustc','+1.95.0','--version']).strip(),candidates={},matched_fdes=0,credited_bytes=0,normalization_masks=[])
 (ROOT/'work').mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='agent3-collector-',dir=ROOT/'work') as temp:
  temp=Path(temp)
  for name,cfg in [('slice',['--cfg','slice_input']),('borrow',['--cfg','borrow_capture']),('move',[])]:
   results=[]
   for repeat in range(2):
    d=temp/f'{name}-{repeat}';d.mkdir();src=d/'candidate.rs';src.write_text(source)
    common=['rustc','+1.95.0','--edition=2024','--crate-name','collector_probe','-C','opt-level=3','-C','overflow-checks=yes',*cfg,str(src)]
    run(common+['--crate-type=lib','--emit=obj','-o',str(d/'candidate.o')]);results.append(object_record(d/'candidate.o'))
    run(common+['--test','-o',str(d/'tests')]);print(name,repeat,run([str(d/'tests'),'--test-threads=1']).strip())
   assert results[0]==results[1]
   assert results[0]['size']!=len(body),'new match requires separate callee/literal proof'
   records['candidates'][name]=results[0];print(name,'UNMATCHED',results[0]['size'],'versus',len(body),'two-build equality PASS')
  for old,new in [('construct(r,state,context)','construct(r,context,state)'),('rows.iter().map','rows.iter().skip(1).map'),('release(self)','{ let _ = self; }')]:
   src=temp/'mutant.rs';src.write_text(source.replace(old,new));exe=temp/'mutant'
   run(['rustc','+1.95.0','--edition=2024','--test','-C','opt-level=3',str(src),'-o',str(exe)])
   run([str(exe),'--test-threads=1'],success=False);print('REJECT Rust mutant',old,'->',new)
 if args.record:
  (HERE/'records.json').write_text(json.dumps(records,indent=2)+'\n');(HERE/'original.txt').write_text(dis)
 else:
  assert records==json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_211_2004);assert dis==(HERE/'original.txt').read_text()
 print('PASS: 18 positive test executions, 3 rejected Rust mutants, 4 rejected native mutations; 0 byte credit')
if __name__=='__main__':main()
