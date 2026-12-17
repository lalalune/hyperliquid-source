# SPDX-License-Identifier: MIT
"""Complete-body structural comparison; no native target execution/CFG evaluator."""
import hashlib
import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

START, END = 0x3ed6d80, 0x3ed6edc
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Basic regions partition each entire body, including padding and epilogues.
REGIONS = [
 ('prologue',0,8,0,8), ('hash',8,0x3a,8,0x3a),
 ('setup',0x3a,0x60,0x3a,0x60), ('start',0x60,0x63,0x60,0x63),
 ('group',0x63,0x7e,0x63,0x80), ('candidate',0x7e,0xc1,0x80,0xc0),
 ('next',0xc1,0xd0,0xc0,0xcd), ('empty',0xd0,0xde,0xcd,0xdb),
 ('advance',0xde,0xee,0xdb,0xeb), ('occupied',0xee,0x102,0xeb,0xfd),
 ('miss',0x102,0x109,0x10c,0x113), ('vacant',0x109,0x125,0x113,0x131),
 ('return',0x125,0x134,0xfd,0x10c), ('reserve',0x134,0x15c,0x131,0x159)]

def digest(data): return hashlib.sha256(data).hexdigest()
def decode(data, address):
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64); md.detail=True
    ins=list(md.disasm(data,address))
    assert sum(i.size for i in ins)==len(data)
    return ins

def compare(root, obj):
    import sys
    sys.path.insert(0,str(root/'tools'))
    from fde_extents import fde_extents
    target=root/'artifacts/node/115/hl-node'
    data=target.read_bytes(); assert digest(data)==SHA
    with target.open('rb') as f:
        elf=ELFFile(f)
        def read(a,n):
            matches=[s for s in elf.iter_sections() if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']]
            assert len(matches)==1
            s=matches[0]; off=s['sh_offset']+a-s['sh_addr']; return data[off:off+n]
        body=read(START,END-START)
        rel={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
        assert rel[0x64dfa78]==0x64ffe90 and rel[0x64e7028]==0x3ee1680
        # The direct caller edge establishes component use independently of labels.
        caller=decode(read(0x433bd38,5),0x433bd38)
        assert len(caller)==1 and caller[0].mnemonic=='call' and caller[0].operands[0].imm==START
        assert any(s['sh_type']=='SHT_NOBITS' and s['sh_addr']<=0x64ffe90<s['sh_addr']+s['sh_size'] for s in elf.iter_sections())
    _, fdes, _=fde_extents(data)
    fde=next(r for r in fdes if r['start']==START); assert fde['end']==END
    with open(obj,'rb') as f:
        elf=ELFFile(f); sec=elf.get_section_by_name('.text.storage_entry'); source=sec.data()
        sym=next(s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name=='storage_entry')
        assert sym['st_value']==0 and sym['st_size']==len(source)==0x159
        symtab=elf.get_section_by_name('.symtab')
        relocs=[{'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':symtab.get_symbol(r['r_info_sym']).name} for r in elf.get_section_by_name('.rela.text.storage_entry').iter_relocations()]
    assert relocs==[{'offset':14,'type':9,'addend':-4,'symbol':'GLOBAL_SEED'}, {'offset':333,'type':9,'addend':-4,'symbol':'storage_reserve'}]
    orig=decode(body,START); built=decode(source,0)
    def regions(ins,source_side):
        result={}; used=[]
        for name,a,z,c,d in REGIONS:
            lo,hi=(c,d) if source_side else (START+a,START+z)
            block=[i for i in ins if lo<=i.address<hi]
            assert block[0].address==lo and block[-1].address+block[-1].size==hi
            result[name]=block; used.extend(i.address for i in block)
        assert sorted(used)==sorted(i.address for i in ins) and len(set(used))==len(used)
        return result
    left,right=regions(orig,False),regions(built,True)
    def comm(op,a,b): return (op,*sorted([a,b],key=repr))
    # Pure expression derivation over two acyclic read-only scalar slices.
    # This does not run target control flow or concrete fixtures.
    def hash_expr(ins,source_side):
        regs={'rdi':0x40000,'rsi':0x20000,'rdx':0x10000}
        mem={0x10000+8*i:f'key{i}' for i in range(4)}
        mem.update({0x20020:'seed',0x30000:'global'})
        def val(i,o):
            if o.type==X86_OP_REG: return regs[i.reg_name(o.reg)]
            assert o.type==X86_OP_MEM and o.size==8
            if o.mem.base==X86_REG_RIP:
                slot=i.address+i.size+o.mem.disp
                assert slot==(0x12 if source_side else 0x64dfa78)
                return 0x30000
            assert not o.mem.index
            return mem[regs[i.reg_name(o.mem.base)]+o.mem.disp]
        for i in ins:
            if i.mnemonic=='mul':
                product=comm('mul128',regs['rax'],val(i,i.operands[0]))
                regs['rax']=('low',product); regs['rdx']=('high',product)
            else:
                assert i.mnemonic in ('mov','xor')
                dest,src=i.operands; assert dest.type==X86_OP_REG and dest.size==8
                name=i.reg_name(dest.reg); value=val(i,src)
                regs[name]=value if i.mnemonic=='mov' else comm('xor',regs[name],value)
        return {k:regs[k] for k in ['rdx','rsi','rbx','r14']}
    assert hash_expr(left['hash'],False)==hash_expr(right['hash'],True)
    # Setup differs only in temporary h2 register and placement of independent
    # ctrl/mask loads. Require complete exact instruction patterns on both sides.
    def text(i): return f'{i.mnemonic} {i.op_str}'.rstrip()
    setup_l=[text(i) for i in left['setup']]
    setup_r=[text(i) for i in right['setup']]
    assert setup_l==['mov rdi, rdx','shr rdi, 0x39','mov rax, qword ptr [rsi]','mov rcx, qword ptr [rsi + 8]', 'movd xmm0, edi','punpcklbw xmm0, xmm0','pshuflw xmm0, xmm0, 0','pshufd xmm0, xmm0, 0x44','xor edi, edi','pcmpeqd xmm1, xmm1']
    assert setup_r==['mov rax, rdx','shr rax, 0x39','movd xmm0, eax','punpcklbw xmm0, xmm0','pshuflw xmm0, xmm0, 0','pshufd xmm0, xmm0, 0x44','mov rax, qword ptr [rsi]','mov rcx, qword ptr [rsi + 8]','xor edi, edi','pcmpeqd xmm1, xmm1']
    labels_l={START+a:n for n,a,z,c,d in REGIONS};labels_r={c:n for n,a,z,c,d in REGIONS}
    edges=[]; proof=[]
    def canon(block,source_side,name):
        labels=labels_r if source_side else labels_l
        out=[]
        for i in block:
            s=text(i)
            if s in ('xchg ax, ax', 'nop'): continue  # architecturally neutral padding
            if i.group(cs.CS_GRP_JUMP):
                assert i.operands[0].type==X86_OP_IMM
                destination=labels[i.operands[0].imm]
                edges.append([('source' if source_side else 'target'),hex(i.address),i.mnemonic,destination])
                # Explicit CFG equality: differing layout makes these edges fallthroughs.
                if name in ('occupied','vacant'):
                    assert i.mnemonic=='jmp' and destination=='return'
                    continue
                s=i.mnemonic+' '+destination
            if i.mnemonic=='call':
                assert name=='reserve' and i.operands[0].mem.base==X86_REG_RIP
                slot=i.address+i.size+i.operands[0].mem.disp
                assert slot==(0x151 if source_side else 0x64e7028)
                s='call storage_reserve'
            out.append(s)
        if name=='candidate':
            if source_side:
                assert out[3]=='imul r10, r10, -0x68'
            else:
                assert out[3:5]==['neg r10','imul r10, r10, 0x68']
                out[3:5]=['imul r10, r10, -0x68']
            # Both multiply by -104 modulo 2^64; following compare overwrites
            # flags before any flag consumer. Valid row offset cannot overflow.
        if name=='vacant':
            assert set(out[-2:])=={'movdqu xmmword ptr [r14 + 0x10], xmm0','movdqu xmmword ptr [r14 + 0x20], xmm1'}
            out[-2:]=sorted(out[-2:]) # independent disjoint stores, no intervening load
        return out
    for name,*_ in REGIONS:
        if name in ('hash','setup'): continue
        a=canon(left[name],False,name); b=canon(right[name],True,name)
        assert a==b,(name,a,b)
        proof.append({'region':name,'instructions':a})
    # Fallthrough edges replaced above really reach the common epilogue.
    assert right['occupied'][-1].address+right['occupied'][-1].size==right['return'][0].address
    assert left['vacant'][-1].address+left['vacant'][-1].size==left['return'][0].address
    # Corruptions challenge structural proof after authenticating the target:
    # every byte participates in fixed disassembly, scalar expression or setup.
    # Function/body hash pins are separate input-integrity checks.
    result={'target_sha256':SHA,'target_fde':fde,'target_body_sha256':digest(body),
      'source_body_sha256':digest(source),'target_length':len(body),'source_length':len(source),
      'target_instructions':len(orig),'source_instructions':len(built),
      'raw_equal':False,'comparison':'complete-body structural correspondence; unequal extents, no aligned-byte score',
      'relocations':relocs,'target_slots':{'0x64dfa78':'0x64ffe90 NOBITS global seed','0x64e7028':'0x3ee1680 reserve'},
      'caller':{'site':'0x433bd38','bytes':caller[0].bytes.hex(),'callee':hex(START)},
      'hash_live_outputs':repr(hash_expr(left['hash'],False)), 'regions':REGIONS,'canonical_regions':proof,'branches':edges}
    raw='\n'.join([label+'\n'+'\n'.join(f'{i.address:08x} {i.bytes.hex():30s} {text(i)}'.rstrip() for i in ins) for label,ins in [('target',orig),('source',built)]])+'\n'
    return result,raw
