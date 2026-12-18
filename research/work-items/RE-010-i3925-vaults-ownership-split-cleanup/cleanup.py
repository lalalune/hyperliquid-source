#!/usr/bin/env python3
"""MIT: static creation cleanup ownership checks; never executes target code."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
from capstone import CS_OP_IMM, CS_OP_MEM, CS_OP_REG, CS_AC_WRITE

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('split_replay', HERE/'split.py')
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
need = r.need
STARTS = (0x1c5b680, 0x26ade80)
EDGES = {0x1cb07ba:0xd8, 0x1cb07da:0x268, 0x1cb07f5:0xc0,
         0x1cb0812:0x268, 0x1cb0832:0x268, 0x1cb084f:0xd8, 0x1cb086c:0x1b0}
CALLS = {0x19:0x64df4a0,0x2e:0x64df4a0,0x44:0x247c0f0,
         0x5b:0x64df4a0,0xd6:0x2447f90,0xfa:0x246e3a0,
         0x102:0x63f0a50,0x107:0x64df4c0}


def uleb(data, pos):
    value = shift = 0
    while True:
        b=data[pos];pos+=1;value|=(b&127)<<shift
        if b<128:return value,pos
        shift+=7
        need(shift<64,'oversized ULEB')


def lsda(t, start):
    data=t.read(t.fdes[start]['lsda'],30)
    need(data[:2]==b'\xff\x9b','LSDA header')
    type_offset,pos=uleb(data,2)
    type_end=pos+type_offset
    need(data[pos]==1,'ULEB call-site encoding');pos+=1
    size,pos=uleb(data,pos);end=pos+size
    rows=[]
    while pos<end:
        row=[]
        for _ in range(4):
            v,pos=uleb(data,pos);row.append(v)
        rows.append(row)
    need(pos==end and type_end==28,'LSDA extent')
    need(rows==[[0x44,5,0xeb,0],[0x49,0xae,0,0],[0xf7,8,0x107,1],[0xff,0xe,0,0]],'cleanup landing ownership')
    return data[:type_end],rows


def inspect(t, start):
    need(t.fdes[start]['end']==start+0x10d,'complete destructor FDE')
    ins=r.instructions(t,start);by={i.address-start:i for i in ins}
    normalized=[];reads=[];stores=[];calls=[];edges=[]
    for i in ins:
        off=i.address-start
        if i.mnemonic=='call':
            o=i.operands[0]
            dest=o.imm if o.type==CS_OP_IMM else i.address+i.size+o.mem.disp
            need(dest==CALLS[off],'callee/slot identity')
            normalized.append([off,'call',hex(dest)])
            calls.append(r.record(i))
        elif i.mnemonic.startswith('j'):
            need(i.operands[0].type==CS_OP_IMM,'direct CFG')
            dest=i.operands[0].imm-start
            need(dest in by,'CFG instruction boundary')
            normalized.append([off,i.mnemonic,dest]);edges.append([off,dest])
        else:
            normalized.append([off,i.mnemonic,i.op_str, i.bytes.hex()])
        if i.mnemonic not in ('lea','nop','call'):
            for n,o in enumerate(i.operands):
                if o.type!=CS_OP_MEM:continue
                need(not o.mem.index and not o.mem.segment,'simple memory addressing')
                base=i.reg_name(o.mem.base)
                write=bool(o.access&CS_AC_WRITE) or (n==0 and i.mnemonic=='mov')
                if write:
                    need(base=='rsp' and 0<=o.mem.disp and o.mem.disp+o.size<=0x68,'private frame store')
                    stores.append([off,o.mem.disp,o.size])
                else:
                    need(base in ('rbx','rdi','rsp'),'known read origin')
                    if base!='rsp':
                        need(base!='rdi' or off==0xa,'input RDI lifetime')
                        need(base!='rbx' or off<0xb7 or off==0xee,'input RBX lifetime')
                        reads.append([off,o.mem.disp,o.size])
    need(len(calls)==len(CALLS),'exact call set')
    # Complete set of RBX definitions: preserve input; replace with local output
    # after final normal input read; exception landing retains the input RBX.
    defs=[]
    for i in ins:
        _,written=i.regs_access()
        if any(i.reg_name(x) in ('rbx','ebx','bx','bl','bh') for x in written):
            defs.append([i.address-start,i.mnemonic,i.op_str])
    need(defs==[[7,'mov','rbx, rdi'],[0xb7,'lea','rbx, [rsp + 0x50]'],
                [0xe7,'pop','rbx'],[0xf3,'add','rbx, 8']], 'input RBX definitions')
    expected_reads=[[0xa,0x20,8],[0x13,0x28,8],[0x1f,0x38,8],[0x28,0x40,8],
      [0x34,0x50,8],[0x4d,0x58,8],[0x61,0,4],[0x66,8,8],[0x6f,0x10,8],
      [0x73,0x18,8],[0xee,0,4]]
    need(reads==expected_reads,'field read contract')
    # Argument and guard witnesses bind interpretation to instructions, not labels.
    expected={0x17:('xor','edx, edx'),0x2c:('xor','edx, edx'),
      0x3b:('neg','rcx'),0x3e:('jno',hex(start+0x4b)),
      0x40:('lea','rdi, [rbx + 0x58]'),0x4b:('jae',hex(start+0x61)),
      0x51:('shl','rax, 3'),0x55:('lea','rsi, [rax + rax*8]'),
      0x59:('xor','edx, edx'),0x61:('cmp','dword ptr [rbx], 2'),
      0x64:('jb',hex(start+0xe3)),0xd0:('mov','rdi, rbx'),0xd3:('mov','rsi, r14'),
      0xf1:('jb',hex(start+0xff)),0xf7:('mov','rdi, rbx')}
    for off,pair in expected.items():need((by[off].mnemonic,by[off].op_str)==pair,'field helper arguments/guard')
    table,landing=lsda(t,start)
    return dict(start=hex(start),end=hex(start+0x10d),fde=t.fdes[start],
      file_offset=hex(t.offset(start)),body_sha256=r.sha(t.body(start)),
      instructions=len(ins),reads=reads,stores=stores,calls=calls,cfg=edges,
      witnesses=[r.record(by[o]) for o in sorted(expected)],
      lsda=table.hex(),landing_rows=landing),normalized


def cleanup_edges(t):
    need(t.fdes[r.START]['end']==r.END,'split extent')
    ins=r.instructions(t,r.START);out=[]
    for n,i in enumerate(ins):
        if i.mnemonic=='call' and i.op_str==hex(STARTS[0]):
            need(i.address in EDGES,'unexpected cleanup call')
            before=ins[n-1]
            need(before.mnemonic=='lea' and before.op_str==f'rdi, [rsp + {hex(EDGES[i.address])}]','local cleanup source')
            need(EDGES[i.address]+0xb8<=0x488,'local object extent')
            out.append([r.record(before),r.record(i)])
    need(len(out)==7,'seven split cleanup edges')
    return out


def main():
    t=r.ops.insert.Target()
    a,na=inspect(t,STARTS[0]);b,nb=inspect(t,STARTS[1]);need(na==nb,'resolved twin identity')
    witnesses=cleanup_edges(t)
    # A mutation is rejected by field/CFG/operand checks or full twin comparison,
    # independently of target digest. No changed target is ever written/executed.
    count=0
    for start in STARTS:
        body=t.body(start)
        for off,byte in enumerate(body):
            bad=r.mutate(t,start+off,bytes([byte^1]))
            def check():
                _,one=inspect(bad,STARTS[0]);_,two=inspect(bad,STARTS[1]);need(one==two,'twin differs')
            r.reject(check,f'destructor {start:x}+{off:x}');count+=1
        for delta in (-1,1):
            bad=copy.copy(t);bad.fdes={**t.fdes,start:{**t.fdes[start],'end':start+0x10d+delta}}
            r.reject(lambda:inspect(bad,start),'FDE extent');count+=1
    for call in EDGES:
        for address in (call-4,call+1):
            bad=r.mutate(t,address,bytes([t.read(address,1)[0]^1]))
            r.reject(lambda:cleanup_edges(bad),'cleanup pointer/edge');count+=1
    # Ttype/LSDA bytes outside the decoded call-site table are retained raw;
    # structural call-site mutations must fail the semantic landing contract.
    for off in range(4,26):
        bad=r.mutate(t,t.fdes[STARTS[0]]['lsda']+off,bytes([t.read(t.fdes[STARTS[0]]['lsda']+off,1)[0]^1]))
        try:lsda(bad,STARTS[0])
        except (ValueError,IndexError):pass
        else:raise AssertionError('LSDA control accepted')
        count+=1
    report={'target':r.ops.insert.SHA,'destructors':[a,b],'split_edges':witnesses,
      'controls':count,'resolved_twins_equal':True,
      'deallocator_slot':hex(0x64df4a0),'deallocator_target':hex(t.relative[0x64df4a0]),
      'parser_sha256':r.sha(Path(r.ops.insert.__file__).read_bytes())}
    path=HERE/'cleanup-observations.json'
    if sys.argv[1:]==['--record']:path.write_text(json.dumps(report,indent=2)+'\n')
    else:
        need(not sys.argv[1:],'no arguments required')
        need(report==json.loads(path.read_text()),'cleanup observation drift')
    print(f'PASS: two complete 269-byte destructors, resolved twin identity; {count} independent corruption/boundary controls')
    print('PASS: 7 local split cleanup arguments; 11 field reads/body, private-frame-only stores; LSDA landing ownership')
    print('Heap ownership, transitive helpers and caller authorization remain assumptions/gaps.')

if __name__=='__main__':main()
