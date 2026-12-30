#!/usr/bin/env python3
"""Rebuild an unmodified compiler object; statically compare a complete #115 FDE. MIT."""
import argparse, hashlib, io, json, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone, elftools
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END,HELPER=0x2316480,0x23164ea,0x23217f0
FLAGS=['--edition=2021','--crate-type=lib','--crate-name=optional_receipt','--emit=obj','-Copt-level=3','-Coverflow-checks=yes','-Ccodegen-units=1','-Crelocation-model=static']
RELS=[dict(offset=30,width=4,type=4,addend=-4,symbol='clone_logs')]
CS=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); CS.detail=True

def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok,msg):
 if not ok: raise ValueError(msg)
def sha(b): return hashlib.sha256(b).hexdigest()
def run(cmd): return subprocess.check_output(list(map(str,cmd)),cwd=ROOT,stderr=subprocess.STDOUT).decode()
def build(src,folder):
 folder.mkdir(); obj=folder/'candidate.o'
 run(['rustc','+1.95.0',*FLAGS,src,'-o',obj])
 elf=ELFFile(io.BytesIO(obj.read_bytes())); syms=elf.get_section_by_name('.symtab')
 sym,=[s for s in syms.iter_symbols() if s.name=='clone_optional_receipt']
 sec=elf.get_section(sym['st_shndx'])
 require(sym['st_value']==0 and sym['st_size']==sec['sh_size'],'complete compiler symbol')
 rels=[]
 for rsec in elf.iter_sections():
  if rsec['sh_type']!='SHT_RELA' or rsec['sh_info']!=sym['st_shndx']: continue
  for r in rsec.iter_relocations():
   s=elf.get_section(rsec['sh_link']).get_symbol(r['r_info_sym'])
   require(s['st_shndx']=='SHN_UNDEF','external helper remains undefined')
   rels.append(dict(offset=r['r_offset'],width=4,type=r['r_info_type'],addend=r['r_addend'],symbol=s.name))
 return sec.data(),rels

def compare(src,target,rels):
 require(len(src)==len(target)==106,'complete 106-byte extents')
 require(rels==RELS,'one PLT32 relocation to clone_logs')
 require(target[29]==src[29]==0xe8,'direct call opcode')
 require(START+34+struct.unpack_from('<i',target,30)[0]==HELPER,'callee binding')
 diffs=[i for i,(a,b) in enumerate(zip(src,target)) if a!=b]
 require(all(30<=i<34 for i in diffs),'non-relocation difference')
 return diffs

def reject(fn):
 try: fn()
 except ValueError: return
 raise ValueError('negative control accepted')
def asm(b,base): return ''.join(f'{i.address:#x} {i.bytes.hex():22} {i.mnemonic} {i.op_str}\n' for i in CS.disasm(b,base))

def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--rebuild',action='store_true'); ap.add_argument('--write',action='store_true'); args=ap.parse_args()
 require(not args.write or args.rebuild,'--write requires --rebuild')
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes(); require(sha(data)==DIGEST,'target digest')
 elf=ELFFile(io.BytesIO(data)); sec=elf.get_section_by_name('.text'); raw=sec.data(); base=sec['sh_addr']
 def at(va,n):
  require(base<=va and va+n<=base+len(raw),'.text membership'); return raw[va-base:va-base+n]
 _,fdes,_=fde_extents(data); by={f['start']:f for f in fdes}
 require(by[START]['end']==END,'exact target FDE')
 target=at(START,106)
 require(sum(i.size for i in CS.disasm(target,START))==106,'complete target decode')
 require(not any(o.type==capstone.x86.X86_OP_MEM and o.mem.base==capstone.x86.X86_REG_RIP for i in CS.disasm(target,START) for o in i.operands),'no literal/table references')
 call=at(0x2a279e7,5)
 require(call[0]==0xe8 and 0x2a279ec+struct.unpack_from('<i',call,1)[0]==START,'receipt caller edge')
 require(by[0x2a26d40]['end']>0x2a279ec,'caller FDE')
 with tempfile.TemporaryDirectory(prefix='receipt-',dir=ROOT/'work') as tmp:
  tmp=Path(tmp); source=HERE/'harness/src/lib.rs'
  if args.rebuild:
   src,rels=build(source,tmp/'a'); require((src,rels)==build(source,tmp/'b'),'independent compiler rebuilds')
   print('PASS two independent rustc 1.95.0 builds; unresolved helper, no placed operands')
  else: src=(HERE/'body.bin').read_bytes(); rels=json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_216_2234)['relocations']
  diffs=compare(src,target,rels)
  controls=0
  for pos in range(106):
   if 30<=pos<34: continue
   bad=bytearray(src); bad[pos]^=1; reject(lambda:compare(bad,target,rels)); controls+=1
  bad=bytearray(target); bad[30]^=1; reject(lambda:compare(src,bad,rels)); controls+=1
  reject(lambda:compare(src,target,[dict(RELS[0],symbol='wrong_clone')])); controls+=1
  reject(lambda:compare(src,target,[])); controls+=1
  reject(lambda:compare(src[:-1],target,rels)); controls+=1
  variants=[]
  if args.rebuild:
   original=source.read_text()
   for label,changed in [('wrong_flags_width',original.replace('pub flags: u16','pub flags: u32')),('changed_cumulative',original.replace('let cumulative=v.cumulative;','let cumulative=v.cumulative.wrapping_add(1);')),('discard_present',original.replace('input.map(', 'input.filter(|_| false).map('))]:
    path=tmp/(label+'.rs'); path.write_text(changed); code,rr=build(path,tmp/label)
    reject(lambda:compare(code,target,rr)); variants.append(dict(name=label,size=len(code),source_body_sha256=sha(code)))
    print(f'REJECT compiled variant {label}: {len(code)} B')
  result=dict(schema_version=1,component='evm-rpc',target='node115',target_sha256=DIGEST,
   start=START,end=END,fde=by[START],source_symbol='clone_optional_receipt',source_body_sha256=sha(src),target_body_sha256=sha(target),
   raw_difference_offsets=diffs,raw_equal_bytes=106-len(diffs),non_relocation_differences=0,relocations=rels,
   relocation_map=[dict(symbol='clone_logs',target_destination=HELPER,offset=30)],
   helper=dict(fde=by[HELPER],sha256=sha(at(HELPER,by[HELPER]['end']-HELPER)),status='external clone boundary; implementation excluded'),
   caller=dict(fde=by[0x2a26d40],callsite=0x2a279e7,bytes=call.hex()), data_references=[],
   flags=FLAGS,compiler=run(['rustc','+1.95.0','-vV']).strip(),capstone=capstone.__version__,pyelftools=elftools.__version__,corruption_controls=controls)
  if args.rebuild: result['variants']=variants
  else: result['variants']=json.loads((HERE/'records.json').read_text())['variants']
  for name,value in [('body.bin',src),('target.asm',asm(target,START).encode()),('source.asm',asm(src,0).encode()),('records.json',(json.dumps(result,indent=2)+'\n').encode())]:
   if args.write: (HERE/name).write_bytes(value)
   else: require((HERE/name).read_bytes()==value,'saved evidence drift: '+name)
  print(f'PASS full FDE {START:#x}..{END:#x}: 106 B, {106-len(diffs)} raw equal, 0 non-relocation diffs')
  print(f'PASS {controls} corruptions rejected; one symbol -> one destination; no literals or jump tables')
  print('No captured code executed; helper implementation and whole-component identity remain open')
if __name__=='__main__': main()
