#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compile independently authored Rust; statically compare and interpret it. No native code runs."""
import hashlib, io, json, struct, subprocess, sys
from functools import lru_cache
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x4ecdf60,0x4ecdf81
TOKEN=bytes.fromhex('6d5dcbd62c50eb637841a657711b8bb9')
MASK=(1<<64)-1

def sha(b):return hashlib.sha256(b).hexdigest()
def decode(b,base):
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    ins=list(md.disasm(b,base))
    assert sum(i.size for i in ins)==len(b)
    return ins

def read_elf(e,va,n):
    for s in e.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
            return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
    raise AssertionError(('unmapped',hex(va),n))

# Complete instruction shape, including all ABI registers; only the PC-relative
# data address is abstracted, and it is checked by resolving its full 16 bytes.
EXPECTED=[('movdqu','xmm0, xmmword ptr [rsi]'),('pcmpeqb',None),
 ('pmovmskb','ecx, xmm0'),('lea','rdx, [rdi + 0x38]'),('xor','eax, eax'),
 ('cmp','ecx, 0xffff'),('cmove','rax, rdx'),('ret','')]
def validate(b,base,read):
    ins=decode(b,base);assert len(ins)==len(EXPECTED)
    for i,(mn,op) in zip(ins,EXPECTED):
        assert i.mnemonic==mn
        if op is not None:assert i.op_str==op
        else:
            assert i.reg_name(i.operands[0].reg)=='xmm0'
            m=i.operands[1].mem
            assert i.reg_name(m.base)=='rip' and m.index==0
            assert read(i.address+i.size+m.disp,16)==TOKEN
    return ins

def interpret(ins,base,key,read):
    # A deliberately bounded static evaluator, not native/emulated target execution.
    regs={'rdi':base,'rax':0,'rdx':0,'ecx':0};xmm=b'';equal=False
    for i in ins:
        m=i.mnemonic
        if m=='movdqu':xmm=key
        elif m=='pcmpeqb':
            const=read(i.address+i.size+i.operands[1].mem.disp,16)
            xmm=bytes(255 if a==b else 0 for a,b in zip(xmm,const))
        elif m=='pmovmskb':regs['ecx']=sum((b>>7)<<j for j,b in enumerate(xmm))
        elif m=='lea':regs['rdx']=(regs['rdi']+i.operands[1].mem.disp)&MASK
        elif m=='xor':regs['rax']=0
        elif m=='cmp':equal=regs['ecx']==i.operands[1].imm
        elif m=='cmove':
            if equal:regs['rax']=regs['rdx']
        elif m=='ret':return regs['rax']
        else:raise AssertionError(m)
    raise AssertionError('no return')

def reject(fn):
    try:fn()
    except (AssertionError,IndexError):return
    raise AssertionError('corruption accepted')

def main():
    blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(blob)==SHA
    elf=ELFFile(io.BytesIO(blob));read=lru_cache(None)(lambda a,n:read_elf(elf,a,n))
    _,fdes=eh_frame_records(blob)
    assert [(f['start'],f['end']) for f in fdes if f['start']==START]==[(START,END)]
    target=read(START,END-START);ti=validate(target,START,read)
    # Producer -> diagnostic constructor -> table slot -> complete helper.
    chains=[(0x5ab415f,'call 0x4ece1f0'),(0x4ece214,'call 0x4ece530'),
            (0x4ece535,'lea rax, [rip + 0x15cff0c]')]
    edges=[]
    for va,expected in chains:
        i=next(capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64).disasm(read(va,15),va))
        assert i.mnemonic+' '+i.op_str==expected
        edges.append({'va':hex(va),'hex':i.bytes.hex(),'instruction':expected})
    rels=[r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x649e460]
    assert len(rels)==1 and rels[0]['r_info_type']==8 and rels[0]['r_addend']==START
    # FDE membership for the three incoming edges; no source-name-only attribution.
    owners=[]
    for va,_ in chains:
        hits=[f for f in fdes if f['start']<=va<f['end']];assert len(hits)==1
        owners.append([hex(hits[0]['start']),hex(hits[0]['end'])])
    work=ROOT/'work/w8-diagnostic-project';work.mkdir(parents=True,exist_ok=True)
    flags=['rustc','+1.95.0','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=abort']
    bodies=[];objects=[]
    for name in ['a','b']:
        out=work/(name+'.o')
        subprocess.run(flags+[str(HERE/'recovery.rs'),'-o',str(out)],check=True,cwd=ROOT)
        objects.append(out.read_bytes())
    assert objects[0]==objects[1]
    obj=ELFFile(io.BytesIO(objects[0]));section=obj.get_section_by_name('.text.diagnostic_project')
    source=section.data();assert len(source)==len(target)
    reloc=obj.get_section_by_name('.rela.text.diagnostic_project');rr=list(reloc.iter_relocations())
    assert len(rr)==1
    r=rr[0];assert (r['r_offset'],r['r_info_type'],r['r_addend'])==(8,2,-4)
    sym=obj.get_section(reloc['sh_link']).get_symbol(r['r_info_sym'])
    data=obj.get_section(sym['st_shndx']).data();offset=sym['st_value']
    constant=data[offset:offset+16];assert constant==TOKEN
    # Relocatable instruction displacement is zero, so PC+12 is a synthetic
    # data coordinate solely for static interpretation; no machine code is patched.
    def source_read(va,n):
        assert va==12 and n==16
        return constant
    si=validate(source,0,source_read)
    assert source[:8]==target[:8] and source[12:]==target[12:]
    controls=0
    for raw,base,reader in [(target,START,read),(source,0,source_read)]:
        for k in range(len(raw)):
            changed=bytearray(raw);changed[k]^=1
            reject(lambda:validate(bytes(changed),base,reader));controls+=1
        for bad in [raw[:-1],raw+b'\xcc']:
            reject(lambda:validate(bad,base,reader));controls+=1
    for k in range(16):
        bad=bytearray(constant);bad[k]^=1
        reject(lambda:validate(source,0,lambda a,n:bytes(bad)));controls+=1
    keys=[TOKEN,bytes(16),bytes([255])*16,TOKEN[::-1]]
    for pos in range(16):
        for value in range(256):
            if value==TOKEN[pos]:continue
            bad=bytearray(TOKEN);bad[pos]=value;keys.append(bytes(bad))
    bases=[0,1,7,8,0x1000,0x7fffffffffffffff,MASK-56,MASK-55,MASK]
    cases=0
    for key in keys:
        for base in bases:
            expected=(base+56)&MASK if key==TOKEN else 0
            assert interpret(ti,base,key,read)==expected
            assert interpret(si,base,key,source_read)==expected
            cases+=1
    result={'target_sha256':SHA,'bounds':[hex(START),hex(END)],
      'target_hex':target.hex(),'target_body_sha256':sha(target),
      'source_hex':source.hex(),'source_body_sha256':sha(source),
      'raw_equal_positions':sum(a==b for a,b in zip(target,source)),
      'body_length':len(target),'outside_pc32_equal_positions':29,
      'instruction_count':len(ti),'calls':0,'branches':0,
      'source_relocation':{'offset':8,'type':'R_X86_64_PC32','addend':-4,
       'symbol':sym.name,'section':obj.get_section(sym['st_shndx']).name,'constant_hex':constant.hex()},
      'target_data_va':'0x4503e0','table_slot':'0x649e460','table_relocation_type':8,
      'table_addend':hex(START),'incoming_edges':edges,'incoming_fdes':owners,
      'static_boundary_cases':cases,'corruption_controls':controls,
      'two_object_builds_equal':True,'rustc':subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),
      'capstone':capstone.__version__,'build_flags':flags,
      'instructions':[{'va':hex(i.address),'hex':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str} for i in ti]}
    path=HERE/'observations.json'
    if '--write' in sys.argv:path.write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else:assert json.loads(path.read_text(encoding="utf-8"))==result
    print(json.dumps({k:result[k] for k in ['body_length','raw_equal_positions','outside_pc32_equal_positions','static_boundary_cases','corruption_controls','two_object_builds_equal']},sort_keys=True))
if __name__=='__main__':main()
