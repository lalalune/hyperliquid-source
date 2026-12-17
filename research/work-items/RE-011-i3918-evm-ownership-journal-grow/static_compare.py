# SPDX-License-Identifier: MIT
import hashlib,sys
from pathlib import Path
import capstone as cs
from elftools.elf.elffile import ELFFile
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha=lambda b:hashlib.sha256(b).hexdigest()
def compare(root,obj,mutate=None):
    path=root/'artifacts/node/115/hl-node'; blob=path.read_bytes();assert sha(blob)==DIGEST
    sys.path.insert(0,str(root/'tools'))
    from fde_extents import fde_extents
    _,fdes,_=fde_extents(blob)
    fde=next(f for f in fdes if f['start']==0x43bc980);assert fde['end']==0x43bc9e4
    with path.open('rb') as f:
        elf=ELFFile(f)
        sections=[(s['sh_addr'],s['sh_offset'],s['sh_size']) for s in elf.iter_sections() if s['sh_type']!='SHT_NOBITS']
        rel={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    def read(a,n):
        offsets=[o+a-v for v,o,z in sections if v<=a and a+n<=v+z];assert len(offsets)==1
        return blob[offsets[0]:offsets[0]+n]
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True
    target=read(0x43bc980,100)
    with obj.open('rb') as f:
        e=ELFFile(f);section=e.get_section_by_name('.text.journal_grow');source=section.data()
        sym=e.get_section_by_name('.symtab');symbol=next(s for s in sym.iter_symbols() if s.name=='journal_grow')
        assert symbol['st_size']==len(source) and symbol['st_value']==0
        rs=e.get_section_by_name('.rela.text.journal_grow');syms=e.get_section(rs['sh_link'])
        reloc=[(r['r_offset'],r['r_info_type'],r['r_addend'],syms.get_symbol(r['r_info_sym']).name) for r in rs.iter_relocations()]
    assert reloc==[(0x37,9,-4,'finish_grow'),(0x5c,9,-4,'grow_error')]
    if mutate is not None:
        offset,value=mutate;source=source[:offset]+bytes([value])+source[offset+1:]
    t=list(md.disasm(target,0x43bc980));s=list(md.disasm(source,0))
    assert len(t)==27 and len(s)==26 and sum(i.size for i in t)==100 and sum(i.size for i in s)==96
    assert t[14].mnemonic=='call' and t[14].operands[0].imm==0x43bd550
    assert s[14].mnemonic=='call' and s[14].address+2==0x37 and s[14].op_str=='qword ptr [rip]'
    slot=t[-1].address+t[-1].size+t[-1].operands[0].mem.disp
    assert slot==0x64df498
    assert s[-1].mnemonic=='call' and s[-1].address+2==0x5c and s[-1].op_str=='qword ptr [rip]'
    assert t[16].mnemonic==s[17].mnemonic=='je'
    assert t[16].operands[0].imm==t[24].address
    assert s[17].operands[0].imm==s[24].address
    txt=lambda i:(i.mnemonic+' '+i.op_str).rstrip()
    # All common instructions before the boundary are exact. Only the call
    # addressing forms differ, with independently checked relocation identities.
    assert list(map(txt,t[:14]))==list(map(txt,s[:14]))
    assert txt(t[15])==txt(s[15])=='cmp dword ptr [rsp], 1'
    assert txt(t[17])=='mov rax, qword ptr [rsp + 8]'
    assert txt(t[18])=='mov qword ptr [rbx + 8], rax'
    assert txt(s[16])=='mov rdi, qword ptr [rsp + 8]'
    assert txt(s[18])=='mov qword ptr [rbx + 8], rdi'
    assert list(map(txt,t[19:24]))==list(map(txt,s[19:24]))
    assert txt(t[24])==txt(s[16])
    assert txt(t[25])==txt(s[24])=='mov rsi, qword ptr [rsp + 0x10]'
    # The only target writes through the journal owner follow the success edge.
    assert [txt(i) for i in t if i.mnemonic=='mov' and i.operands[0].type==cs.x86.X86_OP_MEM]==[
        'mov qword ptr [rbx + 8], rax','mov qword ptr [rbx], r14']
    # Bind this generic Vec specialization to the storage load's journal edge.
    assert rel[0x64e68e8]==0x43bc980
    caller=list(md.disasm(read(0x433bcf0,0x8d9),0x433bcf0))
    xrefs=[]
    for i in caller:
        if i.mnemonic=='call' and i.operands[0].type==cs.x86.X86_OP_MEM and i.operands[0].mem.base==cs.x86.X86_REG_RIP:
            q=i.address+i.size+i.operands[0].mem.disp
            if q==0x64e68e8:xrefs.append(hex(i.address))
    assert xrefs
    report=dict(target_sha256=DIGEST,fde=fde,target_body_sha256=sha(target),source_body_sha256=sha(source),
        target_extent=100,source_extent=96,target_instructions=len(t),source_instructions=len(s),
        relocations=reloc,error_slot=hex(slot),error_target=hex(rel[slot]),finish_grow='0x43bd550',
        caller='0x433bcf0',journal_call_sites=xrefs,branch_edges=[[hex(t[16].address),hex(t[24].address)]],
        comparison='complete structural correspondence; unequal extents; no byte-identity credit')
    raw=''
    for name,ins in [('target',t),('authored Rust',s)]:
        raw+=name+'\n'+''.join(f'{i.address:08x} {i.bytes.hex():<28} {txt(i)}\n' for i in ins)
    return report,raw
