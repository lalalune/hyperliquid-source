#!/usr/bin/env python3
"""MIT. Static #115 subaccount destruction and exception metadata checks."""
import hashlib, io, json, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RANGES={0x297acc0:0x297ae87,0x234e4a0:0x234e5ed,0x2cfa630:0x2cfa7f2,
        0x2313690:0x23136ec,0x2329000:0x2329147,0x230f360:0x230f401,
        0x2e021a0:0x2e0221f}
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); MD.detail=True

ANCHORS={
0x234e512:('mov','qword ptr [rsp + 0x18], rax'),
0x234e517:('mov','qword ptr [rsp + 0x20], r15'),
0x234e52e:('xor','ebx, ebx'),0x234e54c:('call','0x2cfa630'),
0x234e562:('inc','rbx'),0x234e5d0:('mov','qword ptr [rsp + 0x28], rbx'),
0x234e5d5:('lea','rdi, [rsp + 0x18]'),0x234e5da:('call','0x2313690'),
0x2313697:('call','0x2329000'),0x231369c:('mov','rax, qword ptr [rbx]'),
0x23136a2:('je','0x23136be'),0x23136a8:('imul','rsi, rax, 0x158'),
0x23136d5:('imul','rsi, rax, 0x158'),
0x232900e:('mov','rax, qword ptr [rdi + 8]'),
0x2329012:('mov','rcx, qword ptr [rdi + 0x10]'),
0x2329040:('inc','rbp'),0x2329048:('lea','rbx, [r15 + 0x158]'),
0x2329052:('call','0x2314660'),0x232905c:('sub','r12, rbp'),
0x232905f:('je','0x2329107'),0x232906a:('imul','rax, rbp, 0x158'),
0x232907a:('mov','rsi, qword ptr [rcx + rax + 0xa8]'),
0x2329085:('je','0x2329093'),0x2329087:('mov','rdi, qword ptr [r14 + 0xb0]'),
0x2329093:('mov','rax, qword ptr [r14 + 0xc8]'),
0x232909f:('mov','r15, qword ptr [r14 + 0xd0]'),
0x23290a9:('je','0x23290e0'),0x23290b0:('lea','rbx, [rax + 0x28]'),
0x23290c0:('add','rbx, 0x90'),0x23290c7:('dec','r15'),
0x23290cc:('mov','rsi, qword ptr [rbx - 8]'),
0x23290d3:('je','0x23290c0'),0x23290d5:('mov','rdi, qword ptr [rbx]'),
0x23290e0:('mov','rax, qword ptr [r14 + 0xc0]'),
0x23290ea:('je','0x2329040'),0x23290f0:('shl','rax, 4'),
0x23290f4:('lea','rsi, [rax + rax*8]'),
0x2329120:('dec','r12'),0x2329123:('je','0x2329139'),
0x2329125:('lea','rbx, [r15 + 0x158]'),0x232912f:('call','0x230f360'),
0x230f36c:('mov','rsi, qword ptr [rdi + 0xa8]'),
0x230f3fc:('jmp','0x2314660'),
0x2e021ac:('mov','rbx, qword ptr [rdi + 8]'),
0x2e021b0:('mov','r15, qword ptr [rdi + 0x10]'),
0x2e021b7:('je','0x2e021f1'),0x2e021b9:('lea','r12, [rbx + 0x28]'),
0x2e021d0:('add','r12, 0x90'),0x2e021dc:('mov','rsi, qword ptr [r12 - 8]'),
0x2e021f1:('mov','rax, qword ptr [r14]'),
0x2e021f9:('shl','rax, 4'),0x2e021fd:('lea','rsi, [rax + rax*8]'),
0x2cfa7c8:('lea','rdi, [rsp + 0x20]'),0x2cfa7cd:('call','0x2e021a0'),
0x2cfa7d2:('jmp','0x2cfa7d7'),0x2cfa7da:('je','0x2cfa7ea'),
}
PADS={0x297ad3a:0x297ae67,0x297ad6d:0x297ae67,0x297ada8:0x297ae67,
      0x234e54c:0x234e5cd,0x234e55c:0,0x234e5da:0x234e5e7,
      0x2cfa6c8:0x2cfa7d4,0x2cfa6ef:0x2cfa7c5,0x2cfa79c:0,
      0x2313697:0x23136c6,0x2329052:0x2329116,0x232912f:0x2329141}

def semantics(bodies,record):
    ins={i.address:i for a,b in bodies.items() for i in MD.disasm(b,a)}
    for a,want in ANCHORS.items():
        assert (ins[a].mnemonic,ins[a].op_str)==want,hex(a)
    # Validate register-indirect deallocator provenance from actual instructions.
    for a in (0x2329029,0x230f39e,0x2e021bd):
        i=ins[a];assert i.mnemonic=='mov' and i.op_str.startswith('r13, ')
        assert i.address+i.size+i.operands[1].mem.disp==0x64df4a0
    calls={c['site']:c for f in record['functions'] for c in f['calls']}
    for a,p in PADS.items():
        rows=calls[a]['lsda_rows'];assert len(rows)==1 and rows[0][2]==p,hex(a)
    for c in calls.values():
        if c.get('slot')==0x64df4a0:assert c['target']==0x635de30
    return ins

def controls(bodies,record):
    import copy
    for a,off,value,label in [(0x234e5d0,4,0x18,'prefix overwrites capacity'),
        (0x23136a8,3,0x50,'outer allocation stride'),
        (0x2329012,3,0,'length confused with capacity'),
        (0x232907a,4,0xb8,'name length substituted for capacity'),
        (0x23290c0,3,0x80,'nested stride'),
        (0x23290f0,3,3,'nested allocation multiplier'),
        (0x2329120,2,0xc4,'remaining prefix increment'),
        (0x2e021b0,3,0,'helper length confused with capacity')]:
        changed=dict(bodies);start=next(s for s,e in RANGES.items() if s<=a<e)
        b=bytearray(changed[start]);b[a-start+off]=value;changed[start]=bytes(b)
        try:semantics(changed,record)
        except (AssertionError,KeyError):print('REJECT',label)
        else:raise AssertionError(label)
    r=copy.deepcopy(record)
    c=next(c for f in r['functions'] for c in f['calls'] if c['site']==0x2cfa6ef)
    c['lsda_rows'][0][2]=0x2cfa7d4
    try:semantics(bodies,r)
    except AssertionError:print('REJECT lost completed-helper cleanup')
    else:raise AssertionError('wrong landing pad accepted')
    # Half-open LSDA range boundaries: look up actual raw tables, not call records.
    n=0
    for f in record['functions']:
        if not f['lsda_table']:continue
        for s,e,p,action in f['lsda_table']['rows']:
            if not p:continue
            row=[s,e,p,action]
            find=lambda pc:[r for r in f['lsda_table']['rows'] if r[0]<=pc<r[1]]
            assert row in find(s) and row in find(e-1) and row not in find(e)
            n+=1
    print('PASS',n,'landing range start/last/end boundary controls; 9 rejected mutations')

def lsda(blob,start):
    p=0
    def byte():
        nonlocal p
        v=blob[p];p+=1;return v
    def leb():
        v=0
        for shift in range(0,70,7):
            c=byte();v|=(c&127)<<shift
            if c<128:return v
        raise AssertionError('overlong ULEB')
    assert byte()==255
    tt=byte();assert tt in (255,155)
    if tt!=255:leb()
    assert byte()==1
    length=leb(); end=p+length; rows=[]
    while p<end:
        off,n,pad,action=leb(),leb(),leb(),leb()
        rows.append([start+off,start+off+n,start+pad if pad else 0,action])
    assert p==end
    return {'raw_header_and_sites':blob[:end].hex(),'rows':rows}

def extract():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(data).hexdigest()==SHA
    elf=ELFFile(io.BytesIO(data));sections=list(elf.iter_sections())
    def read(a,n):
        s=next(s for s in sections if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
        o=s['sh_offset']+a-s['sh_addr'];return data[o:o+n]
    fdes={r['start']:r for r in eh_frame_records(data)[1]}
    rels={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    dyn=elf.get_section_by_name('.dynsym')
    bodies={a:read(a,e-a) for a,e in RANGES.items()}
    ins={i.address:i for a,b in bodies.items() for i in MD.disasm(b,a)}
    records=[];raw=[]
    for a,e in RANGES.items():
        f=fdes[a];assert f['end']==e
        decoded=list(MD.disasm(bodies[a],a));assert sum(i.size for i in decoded)==e-a
        sites=lsda(read(f['lsda'],256),a) if f['lsda'] else None
        calls=[];edges=[]
        for i in decoded:
            if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
                dest=i.operands[0].imm
                assert dest in ins or dest==0x2314660
                edges.append([i.address,dest])
            if i.mnemonic=='call' or (i.mnemonic=='jmp' and i.operands[0].type!=X86_OP_IMM):
                op=i.operands[0];c={'site':i.address,'operand':i.op_str}
                if op.type==X86_OP_IMM:c['target']=op.imm
                elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                    slot=i.address+i.size+op.mem.disp;r=rels[slot]
                    c.update(slot=slot,type=r['r_info_type'],target=r['r_addend'],symbol=dyn.get_symbol(r['r_info_sym']).name)
                elif i.op_str=='r13':
                    c.update(slot=0x64df4a0,target=rels[0x64df4a0]['r_addend'],resolution='in-body r13 load; checked anchor')
                else:raise AssertionError(i.op_str)
                if sites:c['lsda_rows']=[r for r in sites['rows'] if r[0]<=i.address<r[1]]
                calls.append(c)
        if sites:
            for s,t,p,action in sites['rows']:
                assert a<=s<=t<=e
                assert s in ins and (t in ins or t==e)
                assert not p or p in ins
        records.append(dict(f,body_sha256=hashlib.sha256(bodies[a]).hexdigest(),lsda_table=sites,calls=calls,branch_edges=edges))
        raw.append(f'FDE {a:#x}..{e:#x}')
        # Existing reader and constructor are only cited at calls/landing pads.
        pads={r[2] for r in sites['rows']} if sites else set()
        for i in decoded:
            if a in (0x297acc0,0x2cfa630) and i.mnemonic!='call' and i.address not in pads:continue
            raw.append(f'{i.address:#x} {bytes(i.bytes).hex():24} {i.mnemonic} {i.op_str}'.rstrip())
        if sites:raw.append('LSDA '+json.dumps(sites))
    return bodies, {'target_sha256':SHA,'coordinate_system':'unrebased ELF VA','functions':records},'\n'.join(raw)+'\n'

if __name__=='__main__':
    b,r,raw=extract()
    semantics(b,r)
    controls(b,r)
    print('PASS',len(ANCHORS),'semantic anchors and',len(PADS),'call-to-landing-pad expectations')
    if '--record' in sys.argv:
        (HERE/'observations.json').write_text(json.dumps(r,indent=2)+'\n', encoding="utf-8");(HERE/'raw.txt').write_text(raw, encoding="utf-8")
    else:
        assert json.loads((HERE/'observations.json').read_text(encoding="utf-8"))==r
        assert (HERE/'raw.txt').read_text(encoding="utf-8")==raw
    print('PASS authenticated target; seven FDE extents; instruction-aligned CFG and LSDA ranges')
    print('Tools Python',sys.version.split()[0],'Capstone',capstone.__version__)
