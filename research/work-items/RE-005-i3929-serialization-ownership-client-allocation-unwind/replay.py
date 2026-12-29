#!/usr/bin/env python3
"""MIT. Static client decoder exception ownership proof; no target execution."""
import hashlib, io, json, pathlib, sys
import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records, uleb
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x4fbad90,0x4fbb008
MD=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);MD.detail=True

def parse_lsda(b):
    assert b[:2]==bytes.fromhex('ff9b')
    displacement,p=uleb(b,2,len(b));type_base=p+displacement
    assert b[p]==1;p+=1
    n,p=uleb(b,p,len(b));stop=p+n
    assert stop<=len(b) and type_base<len(b)
    rows=[]
    while p<stop:
        a,p=uleb(b,p,stop);n,p=uleb(b,p,stop);l,p=uleb(b,p,stop);action,p=uleb(b,p,stop)
        assert n and START<=START+a<START+a+n<=END
        rows.append((START+a,START+a+n,START+l if l else 0,action))
    assert p==stop and b[stop:type_base+1]==bytes.fromhex('7f000000')
    assert all(a[1]<=b[0] for a,b in zip(rows,rows[1:]))
    return rows,type_base+1

def provenance(ins,rows,override=None):
    code={i.address:i for i in ins}
    states={START:frozenset(['entry'])};todo=[START];edges=set()
    while todo:
        a=todo.pop();i=code[a];value=states[a];n=a+i.size
        _,written=i.regs_access()
        if any(i.reg_name(r) in ('r14','r14d','r14w','r14b') for r in written):
            value=frozenset([{'mov r14, qword ptr [rsp + 0x3c0]':'block-result-owner',
                'mov r14, rax':'allocated-block-owner',
                'lea r14, [rsp + 0x58]':'stack-block-value'}.get(i.mnemonic+' '+i.op_str,'unknown')])
        if override and a==override[0]:value=frozenset([override[1]])
        successors=[]
        if i.group(cs.CS_GRP_CALL):
            # Both allocation-error calls end in ud2 if they return. Keeping
            # that normal edge models even such an unexpected return safely.
            if a not in (0x4fbaffd,0x4fbafe3,0x4fbafe9,0x4fbb002):successors.append((n,'normal'))
            for lo,hi,lp,act in rows:
                if lo<=a<hi and lp:successors.append((lp,'exception'))
        elif i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type==X86_OP_IMM
            successors.append((i.operands[0].imm,'normal'))
            if i.mnemonic!='jmp':successors.append((n,'normal'))
        elif i.mnemonic not in ('ret','ud2','int3'):successors.append((n,'normal'))
        for dst,kind in successors:
            assert dst in code,(hex(a),hex(dst))
            edges.add((a,dst,kind));merged=states.get(dst,frozenset())|value
            if merged!=states.get(dst):states[dst]=merged;todo.append(dst)
    return states,edges

def check(ins,rows,relocs,override=None):
    code={i.address:i for i in ins}
    assert ins[0].address==START and ins[-1].address+ins[-1].size==END
    assert sum(i.size for i in ins)==END-START
    for lo,hi,lp,act in rows:
        assert lo in code and (hi in code or hi==END) and (not lp or lp in code)
    expected={0x4fbaed0:(0x4fbafbe,0),0x4fbafa4:(0x4fbafef,0),
        0x4fbafb6:(0x4fbafc3,0),0x4fbafcb:(0x4fbafe9,1),
        0x4fbafdb:(0x4fbafe3,1),0x4fbaff5:(0x4fbb002,1)}
    actual={i.address:(lp,act) for i in ins if i.group(cs.CS_GRP_CALL)
        for lo,hi,lp,act in rows if lo<=i.address<hi and lp}
    assert actual==expected,(actual,expected)
    for a,text in {0x4fbaf95:'lea r14, [rsp + 0x58]',0x4fbafc6:'lea rdi, [rsp + 0x48]',
        0x4fbafd0:'lock dec qword ptr [r14]',0x4fbafd6:'lea rdi, [rsp + 0x18]',
        0x4fbaff2:'mov rdi, r14',0x4fbaebc:'mov qword ptr [rsp + 0x18], r14',
        0x4fbae92:'mov edi, 0x368',0x4fbaf0c:'mov edi, 0x28',
        0x4fbaf9a:'mov edi, 8',0x4fbaf9f:'mov esi, 0x368',
        0x4fbafac:'mov edi, 8',0x4fbafb1:'mov esi, 0x28',
        0x4fbafbc:'ud2'}.items():
        assert code[a].mnemonic+' '+code[a].op_str==text if text!='ud2' else code[a].mnemonic=='ud2'
    for a,dst in {0x4fbadad:0x4fb7760,0x4fbaed0:0x5824840,
                  0x4fbafcb:0x5a437d0,0x4fbaff5:0x5a50110,0x4fbaffd:0x63f0a50}.items():
        assert code[a].operands[0].imm==dst
    for a,slot in {0x4fbae97:0x64df480,0x4fbaf11:0x64df480,
                  0x4fbafa4:0x64df490,0x4fbafb6:0x64df490,
                  0x4fbaf7c:0x64e4f98,0x4fbafdb:0x64e4f98,
                  0x4fbafe3:0x64df4c0,0x4fbafe9:0x64df4c0,0x4fbb002:0x64df4c0}.items():
        i=code[a];o=i.operands[0];assert o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP
        assert i.address+i.size+o.mem.disp==slot
    assert relocs[0x64df480]==(8,0x6355830)
    assert relocs[0x64df490]==(8,0x141e251)
    assert relocs[0x64e4f98]==(8,0x5a8d7c0)
    assert relocs[0x64df4c0]==(8,0x1680cab)
    states,edges=provenance(ins,rows,override)
    owners=frozenset(['block-result-owner','allocated-block-owner'])
    for a in (0x4fbafbe,0x4fbafc3,0x4fbafcb,0x4fbafd0,0x4fbafdb):assert states[a]==owners
    for a in (0x4fbafef,0x4fbaff2,0x4fbaff5):assert states[a]==frozenset(['stack-block-value'])
    # Cleanup ordering: pending vector drop precedes block decrement; initial
    # block allocation failure never reaches either owner decrement.
    assert (0x4fbafcb,0x4fbafd0,'normal') in edges
    assert not any(a==0x4fbafbc for a,b,k in edges)
    return actual,states,edges

def main():
    b=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert hashlib.sha256(b).hexdigest()==SHA
    elf=ELFFile(io.BytesIO(b))
    def read(a,n):
        for s in elf.iter_sections():
            if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
                return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
        raise AssertionError('unmapped range')
    fdes=eh_frame_records(b)[1];f=next(x for x in fdes if x['start']==START);assert f['end']==END
    raw=read(START,END-START);ins=list(MD.disasm(raw,START))
    rows,n=parse_lsda(read(f['lsda'],128));lsda=read(f['lsda'],n)
    relocs={r['r_offset']:(r['r_info_type'],r['r_addend']) for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    actual,states,edges=check(ins,rows,relocs)
    plt=list(MD.disasm(read(0x63f0a50,16),0x63f0a50))[0]
    assert plt.mnemonic=='jmp' and plt.operands[0].mem.base==X86_REG_RIP
    unwind_slot=plt.address+plt.size+plt.operands[0].mem.disp
    unwind=[]
    for section in elf.iter_sections():
        if section['sh_type'] not in ('SHT_RELA','SHT_REL'):continue
        symbols=elf.get_section(section['sh_link'])
        for relocation in section.iter_relocations():
            if relocation['r_offset']==unwind_slot:
                unwind.append((relocation['r_info_type'],symbols.get_symbol(relocation['r_info_sym']).name))
    assert unwind==[(7,'_Unwind_Resume')]
    controls=[]
    def rejects(label,fn):
        try:fn()
        except (AssertionError,ValueError,IndexError,KeyError):controls.append(label);return
        raise AssertionError('accepted corruption: '+label)
    for site in actual:
        changed=[(lo,hi,0x4fbafbe if lp!=0x4fbafbe else 0x4fbafef,act) if lo<=site<hi else (lo,hi,lp,act) for lo,hi,lp,act in rows]
        rejects('redirect exception '+hex(site),lambda:check(ins,changed,relocs))
    rejects('stack owner mistaken for allocation',lambda:check(ins,rows,relocs,(0x4fbaf95,'allocated-block-owner')))
    rejects('truncated code',lambda:check(ins[:-1],rows,relocs))
    rejects('changed release relocation',lambda:check(ins,rows,{**relocs,0x64e4f98:(8,0x5a8b3e0)}))
    for address in (0x4fbaf95,0x4fbafc6,0x4fbafd0,0x4fbaff2,0x4fbaf9f):
        changed=bytearray(raw);i=next(i for i in ins if i.address==address)
        changed[address-START+i.size-1]^=1
        rejects('instruction mutation '+hex(address),lambda:check(list(MD.disasm(changed,START)),rows,relocs))
    for size in range(n):rejects('LSDA prefix '+str(size),lambda:parse_lsda(lsda[:size]))
    boundaries=[]
    for lo,hi,lp,act in rows:
        for p,belongs in ((lo,True),(hi-1,True),(hi,False)):
            assert (lo<=p<hi)==belongs;boundaries.append([p,lo,hi,belongs])
    observations={'target_sha256':SHA,'fde':f,'body_sha256':hashlib.sha256(raw).hexdigest(),
        'unwind_resume':{'plt':hex(plt.address),'bytes':plt.bytes.hex(),'slot':hex(unwind_slot),'relocations':unwind},
        'instruction_count':len(ins),'lsda_hex':lsda.hex(),'lsda_rows':rows,
        'exception_calls':{hex(k):[hex(v[0]),v[1]] for k,v in actual.items()},
        'r14_at_cleanup':{hex(a):sorted(states[a]) for a in (0x4fbafbe,0x4fbafc3,0x4fbafcb,0x4fbafd0,0x4fbafef,0x4fbaff5)},
        'helpers':[x for x in fdes if x['start'] in (0x5a437d0,0x5a50110,0x5a8d7c0)],
        'slots':{hex(k):list(relocs[k]) for k in (0x64df480,0x64df490,0x64e4f98,0x64df4c0)},
        'cfg_edges':[[hex(a),hex(d),k] for a,d,k in sorted(edges)],
        'boundary_controls':len(boundaries),'corruption_controls':controls,'capstone':cs.__version__}
    transcript=''.join(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in ins)
    for name,data in [('observations.json',json.dumps(observations,indent=2)+'\n'),('instructions.tsv',transcript)]:
        if '--write' in sys.argv:(P/name).write_text(data, encoding="utf-8")
        else:assert (P/name).read_text(encoding="utf-8")==data,name+' drift'
    print(f'PASS: {END-START} static code bytes; {len(actual)} exception-call bindings; {len(boundaries)} boundaries; {len(controls)} corruption controls; no target execution')
if __name__=='__main__':main()
