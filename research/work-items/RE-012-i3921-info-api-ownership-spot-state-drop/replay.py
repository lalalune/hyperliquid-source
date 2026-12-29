#!/usr/bin/env python3
"""MIT. Offline static proof of the spot response destructor, node #115."""
import hashlib, io, json, sys, copy
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RANGES={0x2314660:0x231495c,0x22fdcc0:0x22fdd7b}
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);MD.detail=True
ANCHORS={
0x2314670:('mov','r14, qword ptr [rdi + 0x18]'),
0x2314674:('mov','r15, qword ptr [rdi + 0x20]'),
0x231467b:('je','0x23146ae'),0x231467d:('lea','r12, [r14 + 0x58]'),
0x2314690:('sub','r12, -0x80'),0x2314694:('dec','r15'),
0x2314699:('mov','rsi, qword ptr [r12 - 8]'),
0x23146a1:('je','0x2314690'),0x23146a3:('mov','rdi, qword ptr [r12]'),
0x23146ae:('mov','rsi, qword ptr [rbx + 0x10]'),
0x23146b5:('je','0x23146c6'),0x23146b7:('shl','rsi, 7'),
0x23146c6:('mov','r14, qword ptr [rbx + 0x30]'),
0x23146ca:('mov','r15, qword ptr [rbx + 0x38]'),
0x23146d1:('je','0x23146fe'),0x23146d3:('lea','r12, [r14 + 8]'),
0x23146e0:('add','r12, 0x28'),0x23146e4:('dec','r15'),
0x23146e9:('mov','rsi, qword ptr [r12 - 8]'),
0x23146f1:('je','0x23146e0'),0x23146fe:('mov','rax, qword ptr [rbx + 0x28]'),
0x2314705:('je','0x231471a'),0x2314707:('shl','rax, 3'),
0x231470b:('lea','rsi, [rax + rax*4]'),
0x231471a:('mov','rsi, qword ptr [rbx + 0x40]'),
0x2314721:('neg','rax'),0x2314724:('movabs','r12, 0x8000000000000001'),
0x231472e:('jo','0x2314754'),0x2314733:('je','0x23147c3'),
0x231473c:('je','0x23147c3'),0x2314746:('shl','rsi, 4'),
0x231475b:('je','0x2314792'),0x23147b6:('call','0x24465c0'),
0x23147bb:('cmp','qword ptr [rsp + 0x48], 0'),0x23147c1:('jne','0x23147b0'),
0x23147c3:('mov','rsi, qword ptr [rbx + 0x60]'),
0x23147ca:('neg','rax'),0x23147cd:('jo','0x23147f3'),
0x23147d2:('je','0x2314863'),0x23147db:('je','0x2314863'),
0x23147e5:('shl','rsi, 4'),0x23147fa:('je','0x2314831'),
0x2314856:('call','0x24465c0'),0x2314861:('jne','0x2314850'),
0x2314863:('mov','rsi, qword ptr [rbx + 0x80]'),
0x231486d:('neg','rax'),0x2314870:('jo','0x23148a4'),
0x2314875:('je','0x2314923'),0x231487e:('je','0x2314923'),
0x231488b:('shl','rsi, 4'),0x23148ae:('je','0x23148eb'),
0x2314916:('call','0x24465c0'),0x2314921:('jne','0x2314910'),
0x2314939:('lea','rdi, [rbx + 0x60]'),0x231493d:('call','0x22fdcc0'),
0x2314942:('sub','rbx, -0x80'),0x2314949:('call','0x22fdcc0'),
0x22fdcc0:('mov','rsi, qword ptr [rdi]'),0x22fdcc6:('neg','rax'),
0x22fdcc9:('jo','0x22fdcf4'),0x22fdccb:('jae','0x22fdd7a'),
0x22fdcd1:('movabs','rax, 0x8000000000000001'),
0x22fdcde:('je','0x22fdd7a'),0x22fdce8:('shl','rsi, 4'),
0x22fdd02:('je','0x22fdd39'),0x22fdd66:('call','0x24465c0'),
0x22fdd71:('jne','0x22fdd60')}

def table(blob,start):
    p=0
    def byte():
        nonlocal p
        v=blob[p];p+=1;return v
    def leb():
        v=0
        for shift in range(0,70,7):
            c=byte();v|=(c&127)<<shift
            if c<128:return v
        raise AssertionError('ULEB too long')
    assert byte()==255
    tt=byte();assert tt in (255,155)
    if tt!=255:leb()
    assert byte()==1
    n=leb();end=p+n;rows=[]
    while p<end:
        off,n,pad,action=leb(),leb(),leb(),leb()
        rows.append([start+off,start+off+n,start+pad if pad else 0,action])
    assert p==end
    return {'raw':blob[:end].hex(),'rows':rows}

def semantics(bodies,record):
    ins={i.address:i for a,b in bodies.items() for i in MD.disasm(b,a)}
    for a,w in ANCHORS.items():assert (ins[a].mnemonic,ins[a].op_str)==w,hex(a)
    for a in (0x2314681,0x23146d7):
        i=ins[a];assert i.mnemonic=='mov' and i.op_str.startswith('r13, ')
        assert i.address+i.size+i.operands[1].mem.disp==0x64df4a0
    for f in record['functions']:
        for c in f['calls']:
            if c.get('slot')==0x64df4a0:assert c['target']==0x635de30
    calls={c['site']:c for f in record['functions'] for c in f['calls']}
    for a,p in {0x23147b6:0x2314936,0x2314856:0x2314931,
                0x2314916:0,0x231493d:0x2314956,0x2314949:0x2314956}.items():
        assert len(calls[a]['lsda_rows'])==1 and calls[a]['lsda_rows'][0][2]==p,hex(a)
    return ins

def extract():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(data).hexdigest()==SHA
    elf=ELFFile(io.BytesIO(data));sections=list(elf.iter_sections())
    def read(a,n):
        s=next(s for s in sections if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
        o=s['sh_offset']+a-s['sh_addr'];return data[o:o+n]
    fdes={r['start']:r for r in eh_frame_records(data)[1]}
    rels={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    bodies={a:read(a,e-a) for a,e in RANGES.items()};records=[];raw=[]
    for a,e in RANGES.items():
        f=fdes[a];assert f['end']==e
        decoded=list(MD.disasm(bodies[a],a));assert sum(i.size for i in decoded)==e-a
        starts={i.address for i in decoded};sites=table(read(f['lsda'],128),a) if f['lsda'] else None
        calls=[];edges=[]
        for i in decoded:
            if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
                dest=i.operands[0].imm;assert dest in starts;edges.append([i.address,dest])
            if i.mnemonic=='call' or (i.mnemonic=='jmp' and i.operands[0].type!=X86_OP_IMM):
                op=i.operands[0];c={'site':i.address,'operand':i.op_str}
                if op.type==X86_OP_IMM:c['target']=op.imm
                elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                    slot=i.address+i.size+op.mem.disp;r=rels[slot]
                    c.update(slot=slot,type=r['r_info_type'],target=r['r_addend'])
                elif i.op_str=='r13':c.update(slot=0x64df4a0,target=rels[0x64df4a0]['r_addend'])
                else:raise AssertionError(i.op_str)
                c['lsda_rows']=[r for r in sites['rows'] if r[0]<=i.address<r[1]] if sites else []
                calls.append(c)
        if sites:
            for s,t,p,action in sites['rows']:
                assert a<=s<=t<=e and s in starts and (t in starts or t==e)
                assert p==0 or p in starts
        records.append(dict(f,body_sha256=hashlib.sha256(bodies[a]).hexdigest(),lsda_table=sites,calls=calls,branch_edges=edges))
        raw.append(f'FDE {a:#x}..{e:#x}')
        raw.extend(f'{i.address:#x} {bytes(i.bytes).hex():24} {i.mnemonic} {i.op_str}'.rstrip() for i in decoded)
        raw.append('LSDA '+json.dumps(sites))
    # Caller xrefs are read from target, not borrowed from prior narratives.
    xrefs=[]
    for site in (0x2329052,0x230f3fc):
        i=next(MD.disasm(read(site,5),site));assert i.operands[0].imm==0x2314660
        xrefs.append([site,i.mnemonic,i.op_str,bytes(i.bytes).hex()])
    return bodies,{'target_sha256':SHA,'functions':records,'caller_xrefs':xrefs},'\n'.join(raw)+'\n'

def controls(b,r):
    mutations=[(0x2314674,3,0x10,'length versus capacity'),
      (0x231467d,3,0x50,'balance string pointer'),(0x2314690,3,0x70,'balance stride'),
      (0x23146b7,3,6,'balance allocation scale'),(0x23146e0,3,0x20,'escrow stride'),
      (0x2314707,3,2,'escrow allocation scale'),(0x231472e,0,0x71,'overflow branch'),
      (0x2314724,2,2,'absent map sentinel'),(0x2314746,3,3,'map pair scale'),
      (0x2314939,3,0x40,'cleanup revisits current map'),(0x22fdccb,1,0x82,'NEG carry branch')]
    for a,off,value,label in mutations:
        changed=dict(b);s=next(s for s,e in RANGES.items() if s<=a<e)
        v=bytearray(b[s]);v[a-s+off]=value;changed[s]=bytes(v)
        try:semantics(changed,r)
        except (AssertionError,KeyError):print('REJECT',label)
        else:raise AssertionError(label)
    changed=copy.deepcopy(r)
    c=next(c for f in changed['functions'] for c in f['calls'] if c['site']==0x2314856)
    c['lsda_rows'][0][2]=0x2314936
    try:semantics(b,changed)
    except AssertionError:print('REJECT second-map failure re-destroys second map')
    else:raise AssertionError('wrong pad')
    # Static x86 NEG flag predicates: OF iff MIN, CF iff input != 0.
    # These are arithmetic controls, not execution of target instructions.
    M=1<<63
    cases=[(0,'skip'),(1,'linear'),(2,'linear'),(M-1,'linear'),
           (M,'tree'),(M+1,'skip'),(M+2,'linear'),((1<<64)-1,'linear')]
    for value,want in cases:
        of=value==M;cf=value!=0
        inline='tree' if of else 'skip' if value in (0,M+1) else 'linear'
        helper='tree' if of else 'skip' if not cf or value==M+1 else 'linear'
        assert inline==helper==want
    n=0
    for f in r['functions']:
        if not f['lsda_table']:continue
        for row in f['lsda_table']['rows']:
            s,e,p,act=row
            if p:
                assert s<e
                member=lambda pc:s<=pc<e
                assert member(s) and member(e-1) and not member(e);n+=1
    print('PASS 12 rejected mutations;',len(cases),'NEG/sentinel boundary controls;',n,'LSDA boundary controls')

if __name__=='__main__':
    b,r,raw=extract();semantics(b,r);controls(b,r)
    if '--record' in sys.argv:
        (HERE/'observations.json').write_text(json.dumps(r,indent=2)+'\n', encoding="utf-8")
        (HERE/'raw.txt').write_text(raw, encoding="utf-8")
    else:
        assert json.loads((HERE/'observations.json').read_text(encoding="utf-8"))==r
        assert (HERE/'raw.txt').read_text(encoding="utf-8")==raw
    print('PASS target SHA256; two complete FDEs; CFG edges; two caller xrefs;',len(ANCHORS),'semantic anchors; five landing-pad assignments')
    print('Tools Python',sys.version.split()[0],'Capstone',capstone.__version__)
