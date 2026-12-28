#!/usr/bin/env python3
"""MIT. Static target observations and independently compiled data comparison."""
import argparse, hashlib, io, json, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def require(v):
    if not v: raise ValueError('rejected')
def sha(b): return hashlib.sha256(b).hexdigest()
def build(src,out):
    subprocess.run(['rustc','+1.95.0','--crate-name','recipient_alphabet','--crate-type','lib','-O','--emit=obj',str(src),'-o',str(out)],check=True)
    e=ELFFile(io.BytesIO(out.read_bytes()))
    sym=next(s for s in e.get_section_by_name('.symtab').iter_symbols() if s.name=='RECIPIENT_ALPHABET')
    sec=e.get_section(sym['st_shndx']); require(sym['st_size']==186)
    require(not any(s['sh_type'] in ('SHT_REL','SHT_RELA') and s['sh_info']==sym['st_shndx'] for s in e.iter_sections()))
    return sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--rebuild',action='store_true'); ap.add_argument('--record',action='store_true'); args=ap.parse_args()
    b=(ROOT/'artifacts/node/115/hl-node').read_bytes(); require(sha(b)==SHA)
    e=ELFFile(io.BytesIO(b))
    def read(a,n):
        s=next(s for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
        return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
    ends={r['start']:r['end'] for r in fde_extents(b)[1] if r['section']=='.text'}
    require(ends[0x44daf80]==0x44db1c4)
    dis=Cs(CS_ARCH_X86,CS_MODE_64)
    ins={i.address:i for i in dis.disasm(read(0x44daf80,ends[0x44daf80]-0x44daf80),0x44daf80)}
    facts={0x44daf8f:('test','ecx, ecx'),0x44daf91:('je','0x44db045'),0x44dafa7:('lea','r8, [rip - 0x3d07e96]'),0x44db01a:('cmp','qword ptr [rsp + 0x10], 0x20'),0x44db04f:('cmp','word ptr [rsi], 0x7830'),0x44db089:('cmp','r14, 0x40'),0x44db137:('mov','word ptr [rbx], 0x1a2'),0x44db154:('mov','word ptr [rbx], 0xbb')}
    # Resolve LEA arithmetically instead of relying on a printed displacement.
    lea=ins[0x44dafa7]; require(lea.mnemonic=='lea' and lea.address+lea.size+int.from_bytes(lea.bytes[-4:],'little',signed=True)==0x7d3118)
    del facts[0x44dafa7]
    for a,(mn,op) in facts.items(): require((ins[a].mnemonic,ins[a].op_str)==(mn,op))
    rels={r['r_offset']:r for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
    for slot,dest in [(0x64e7b68,0x44daf80),(0x64e1aa8,0x161b4d0)]: require(rels[slot]['r_info_type']==8 and rels[slot]['r_addend']==dest)
    chain=[]
    for a,n,mn,op in [(0x44daff2,5,'call','0x3d9e6a0'),(0x3d9e74b,6,'call','qword ptr [rip + 0x2743357]'),(0x161b52c,5,'movzx','ebx, byte ptr [r9 + rax]'),(0x161b531,7,'cmp','rbx, 0xff'),(0x161b575,4,'imul','r13, r13, 0x3a')]:
        i=next(dis.disasm(read(a,n),a)); require(i.size==n and (i.mnemonic,i.op_str)==(mn,op)); chain.append({'va':a,'bytes':i.bytes.hex(),'mnemonic':mn,'operands':op})
    target=read(0x7d3118,186)
    work=ROOT/'work/agent3/recipient-alphabet'; work.mkdir(parents=True,exist_ok=True)
    first=build(P/'alphabet.rs',work/'one.o'); require(first==build(P/'alphabet.rs',work/'two.o')); require(first==target)
    controls=0
    def reject(candidate):
        nonlocal controls
        require(candidate!=target); controls+=1
    for label,old,new in [('alphabet','123456789A','213456789A'),('sentinel','[255; 128]','[254; 128]'),('index','i as u8','(i + 1) as u8')]:
        src=work/(label+'.rs'); src.write_text((P/'alphabet.rs').read_text(encoding="utf-8").replace(old,new), encoding="utf-8"); reject(build(src,work/(label+'.o')))
    reject(target[:-1]); reject(read(0x7d3119,186))
    changed=bytearray(target); changed[48]^=1; reject(bytes(changed))
    result={'target_sha256':SHA,'source_sha256':sha((P/'alphabet.rs').read_bytes()),'section':'.rodata','start':0x7d3118,'end':0x7d31d2,'bytes':186,'raw_equal_bytes':186,'relocations':[],'normalization_masks':[],'compiled_sha256':sha(first),'two_builds_equal':True,'negative_controls':controls,'helper_fde':{'start':0x44daf80,'end':ends[0x44daf80],'sha256':sha(read(0x44daf80,ends[0x44daf80]-0x44daf80))},'decoder_chain':chain,'checked_instructions':[{'va':a,'mnemonic':ins[a].mnemonic,'operands':ins[a].op_str,'bytes':ins[a].bytes.hex()} for a in sorted([*facts,0x44dafa7])],'new_fde_windows':0,'registry_credit':0,'limitations':['shared alphabet is not exclusive EVM data','full decoder behavior and code identity not claimed','prior whole-ELF data coverage not additive','ownership remains inferred']}
    text=json.dumps(result,indent=2)+'\n'
    if args.record: (P/'records.json').write_text(text, encoding="utf-8")
    else: require((P/'records.json').read_text(encoding="utf-8")==text)
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__': main()
