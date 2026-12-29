#!/usr/bin/env python3
"""MIT. Static #115 QC projector ownership proof; no captured execution."""
import bisect
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DEP = HERE.parent/'RE-008-i3926-consensus-ownership-qc-key-projectors/check.py'
spec = importlib.util.spec_from_file_location('projector_evidence', DEP)
p = importlib.util.module_from_spec(spec); spec.loader.exec_module(p)
require = p.require
OWNER, SLOT = 0x4e2bbb0, 0x64eb2f0
EXTENTS = {OWNER:0x4e2c157,0x57e8870:0x57e896d,0x4ec7a00:0x4ec7b0c,
           0x4ec8c00:0x4ec8e80,0x5113210:0x5113454,0x4ec8580:0x4ec87cd,
           0x57e7f20:0x57e82e0,0x57e82e0:0x57e886c}
# Exact field-name slices, argument offsets and directly bound writers.
FIELDS = {
0x4ec8c00: [(0x4ec8cbc,'proposer',0xe4,0x510f4c0),(0x4ec8ce0,'round',0xb0,0x5113050),
 (0x4ec8d04,'tx_hashes',0xa0,0x5112e00),(0x4ec8d24,'time',0xd8,0x51112f0),
 (0x4ec8d40,'qc',0,0x5113210),(0x4ec8d5d,'tc',0x60,0x5110a90),(0x4ec8d80,'hash',0xb8,0x510fef0)],
0x4ec8580: [(0x4ec8639,'hardfork',0x18,0x51117b0),(0x4ec865a,'round',0x28,0x5113050),
 (0x4ec8677,'certified_parent_round',0x30,0x5113050),(0x4ec8694,'committed_round',0x38,0x5110430),
 (0x4ec86b1,'block_hash',0x40,0x510fef0),(0x4ec86cd,'signers',0,0x510f990)]}
# Bounded transfer ranges, not whole dumps. Includes both vector call sites,
# branch selector, output ownership transfer, saturating round, and consumer chain.
RANGES = [(0x4e2bbb0,0x4e2bbc7),(0x4e2bbf5,0x4e2bc2b),(0x4e2bc91,0x4e2bcae),
 (0x4e2bdd7,0x4e2bde9),(0x4e2be03,0x4e2be10),(0x4e2be72,0x4e2be84),
 (0x4e2bf84,0x4e2bfa8),(0x4e2c00f,0x4e2c066),(0x4e2c073,0x4e2c0a2),
 (0x57e887c,0x57e889d),(0x4ec7a0c,0x4ec7a2e),(0x511323e,0x5113241),(0x51132c0,0x51132db)]

def decoded(im,start,body=None):
    body=im.body(start) if body is None else body
    require(len(body)==EXTENTS[start]-start,'FDE extent')
    ins=list(im.md.disasm(body,start))
    require(sum(x.size for x in ins)==len(body),'complete decode')
    return ins

def field_table(im,start,ins):
    table=[]; selected=[]
    for site,name,off,dest in FIELDS[start]:
        j=next(k for k,x in enumerate(ins) if x.address==site)
        call=ins[j]; require(call.mnemonic=='call' and call.operands[0].type==X86_OP_IMM and call.operands[0].imm==dest,'field writer binding')
        window=ins[max(0,j-7):j]
        lengths=[x.operands[1].imm for x in window if x.mnemonic=='mov' and x.op_str.startswith('edx, ') and x.operands[1].type==X86_OP_IMM]
        require(lengths and lengths[-1]==len(name),'literal length')
        loads=[x for x in window if x.mnemonic=='lea' and x.op_str.startswith('rsi, [rip')]
        require(loads,'literal address load'); load=loads[-1];addr=load.address+load.size+load.operands[1].mem.disp
        at=im.offset(addr,len(name));require(im.data[at:at+len(name)]==name.encode(),'literal bytes')
        args=[x for x in window if (x.mnemonic=='lea' and x.op_str.startswith('rcx, [r14')) or (x.mnemonic=='mov' and x.op_str=='rcx, r14')]
        require(args,'field argument');arg=args[-1]
        actual=arg.operands[1].mem.disp if arg.mnemonic=='lea' else 0
        if name=='hash':
            adds=[x for x in window if x.mnemonic=='add' and x.op_str=='r14, 0xb8'];require(adds,'hash base advance');actual=0xb8
        require(actual==off,'field offset')
        table.append(dict(site=hex(site),name=name,offset=off,literal=hex(addr),length=len(name),writer=hex(dest)))
        selected.extend(x.address for x in ins[max(0,j-7):j+1])
    return table,set(selected)

def paths(ins):
    """Static normal CFG call sequences. Does not execute instructions or callees."""
    nodes={x.address:x for x in ins};end=ins[-1].address+ins[-1].size
    todo=[(ins[0].address,())];seen=set();returns=set()
    while todo:
        a,calls=todo.pop()
        if (a,calls) in seen:continue
        seen.add((a,calls));require(a in nodes,'CFG instruction boundary');x=nodes[a];n=a+x.size
        if x.mnemonic=='ret':returns.add(calls);continue
        if x.mnemonic=='ud2':continue
        if x.mnemonic=='call':
            require(x.operands[0].type==X86_OP_IMM,'normal owner indirect call')
            calls=calls+(x.operands[0].imm,)
        if x.group(capstone.CS_GRP_JUMP):
            require(x.operands[0].type==X86_OP_IMM,'normal owner indirect jump')
            todo.append((x.operands[0].imm,calls))
            if x.mnemonic=='jmp':continue
        require(n<end,'unexpected fallthrough');todo.append((n,calls))
    return sorted(returns)

def slot_calls(im):
    sec=next(s for s in im.sections if s['name']=='.text')
    data=im.data[sec['offset']:sec['offset']+sec['size']];starts=sorted(im.ends);rows=[]
    for prefix in (b'\xff\x15',b'\xff\x25'):
        pos=data.find(prefix)
        while 0<=pos<=len(data)-6:
            va=sec['address']+pos
            if va+6+struct.unpack_from('<i',data,pos+2)[0]==SLOT:
                owner=starts[bisect.bisect_right(starts,va)-1]
                ins=decoded(im,owner);hits=[x for x in ins if x.address==va and x.size==6 and x.mnemonic in ('call','jmp')]
                require(len(hits)==1,'slot xref boundary');rows.append([hex(owner),hex(va),hits[0].mnemonic])
            pos=data.find(prefix,pos+1)
    return sorted(rows)

def main():
    im=p.Image();require(im.rels[SLOT]==[(8,0,OWNER)],'unique RELATIVE owner binding')
    allins={};fdes=[]
    for start,end in EXTENTS.items():
        require(im.ends[start]==end,'actual FDE boundary');ins=decoded(im,start);allins[start]=ins
        bounds={x.address for x in ins};branches=[];indirect=[]
        for x in ins:
            if x.group(capstone.CS_GRP_JUMP):
                if x.operands[0].type==X86_OP_IMM:
                    dst=x.operands[0].imm;require(dst in bounds,'local branch boundary');branches.append([hex(x.address),hex(dst)])
                else:indirect.append(hex(x.address))
        fdes.append(dict(start=hex(start),end=hex(end),file_offset=hex(im.offset(start)),sha256=p.digest(im.body(start)),instructions=len(ins),direct_branches=branches,unresolved_indirect_jumps=indirect,unwind_records=[f for f in im.fdes if f['start']==start]))
    expected=[(0x57e8d40,0x5acc370),(0x57e8d40,0x5acc370,0x5ba6950,0x4dbffc0)]
    require(paths(allins[OWNER])==expected,'owner normal call sequences')
    xrefs=slot_calls(im)
    require(xrefs==[['0x57e7f20','0x57e8246','call'],['0x57e82e0','0x57e8325','call'],['0x57e8870','0x57e8887','call']],'slot caller census')
    direct,rejected,taken=p.incoming(im,{OWNER})
    require(not direct and not rejected and taken==[[SLOT,8,0,OWNER]],'owner direct/RELATIVE census')
    tables={};selected=set()
    for start in FIELDS:
        tables[hex(start)],sites=field_table(im,start,allins[start]);selected|=sites
    flat={x.address:x for ins in allins.values() for x in ins}
    for lo,hi in RANGES:
        selected|={a for a in flat if lo<=a<hi}
    # Fix the observable dataflow instructions as separate evidence obligations.
    anchors={0x4e2bc22:('cmovne','rdx, rax'),0x4e2bca6:('cmovne','rcx, rsi'),
     0x4e2bcaa:('cmove','rax, rdx'),0x4e2c00f:('inc','r13'),
     0x4e2c019:('cmovne','rax, r13'),0x4e2c039:('mov','qword ptr [rbx + 0xb0], rax'),
     0x4e2c093:('movups','xmmword ptr [rbx], xmm0'),
     0x57e8895:('mov','rsi, r14'),0x4ec7a17:('call','0x4ec8c00'),0x51132d6:('call','0x4ec8580'),0x511323e:('mov','r15, rcx'),0x51132d3:('mov','rsi, r15')}
    for a,want in anchors.items():require((flat[a].mnemonic,flat[a].op_str)==want,'transfer anchor')
    controls=[]
    def check_anchor(start,body,address,want):
        hit=next(x for x in decoded(im,start,body) if x.address==address)
        require((hit.mnemonic,hit.op_str)==want,'transfer anchor control')
    def reject(fn,label):
        try:fn()
        except (ValueError,StopIteration):controls.append(label)
        else:raise ValueError('control accepted: '+label)
    for start,site,label in [(OWNER,0x4e2bde4,'projector call'),(OWNER,0x4e2be7f,'alternate projector call')]:
        body=bytearray(im.body(start));body[site-start+1]^=1
        reject(lambda:require(paths(decoded(im,start,body))==expected,'call binding'),label)
    for start,site in [(0x4ec8c00,0x4ec8d38),(0x4ec8580,0x4ec86c5)]:
        body=bytearray(im.body(start));body[site-start+1]^=1
        reject(lambda:field_table(im,start,decoded(im,start,body)),'field length '+hex(site))
    body=bytearray(im.body(0x4ec8c00));body[0x4ec8d4a-0x4ec8c00+3]^=1
    reject(lambda:field_table(im,0x4ec8c00,decoded(im,0x4ec8c00,body)),'tc field offset')
    reject(lambda:decoded(im,OWNER,im.body(OWNER)[:-1]),'truncated owner FDE')
    reject(lambda:require([(8,0,OWNER+1)]==im.rels[SLOT],'slot addend'),'shifted RELATIVE destination')
    body=bytearray(im.body(OWNER));body[0x4e2c019-OWNER+2]=0x44
    reject(lambda:check_anchor(OWNER,body,0x4e2c019,anchors[0x4e2c019]),'saturation cmovne changed to cmove')
    body=bytearray(im.body(0x57e8870));body[0x57e8895-0x57e8870+2]=0xff
    reject(lambda:check_anchor(0x57e8870,body,0x57e8895,anchors[0x57e8895]),'consumer argument changed')
    # Algebraic boundary checks of INC/CMOVNE, not execution of target code.
    maximum=(1<<64)-1
    boundary=[]
    for x in (0,1,maximum-1,maximum):
        wrapped=(x+1)&maximum
        value=wrapped if wrapped!=0 else maximum
        require(value==min(x+1,maximum),'saturating round algebra')
        boundary.append([x,value])
    raw=''.join(f'{a:#x}\t{flat[a].bytes.hex()}\t{flat[a].mnemonic} {flat[a].op_str}\n' for a in sorted(selected))
    result=dict(target_sha256=p.SHA,dependency_sha256=p.digest(DEP.read_bytes()),capstone=capstone.__version__,fdes=fdes,
                slot=hex(SLOT),slot_callers=xrefs,normal_owner_call_sequences=[[hex(a) for a in row] for row in expected],fields=tables,
                controls=controls,round_algebra_boundaries=boundary,selected_instructions=len(selected))
    for name,data in [('observations.json',json.dumps(result,indent=2)+'\n'),('raw.tsv',raw)]:
        path=HERE/name
        if '--record' in sys.argv and not path.exists():path.write_text(data, encoding="utf-8")
        require(path.read_text(encoding="utf-8")==data,'snapshot '+name)
    print('PASS: 8 complete FDE decodes; 3 bound slot callers; 13 named fields; 2 normal call sequences; 9 corruption controls; 4 round algebra boundaries')
if __name__=='__main__':main()
