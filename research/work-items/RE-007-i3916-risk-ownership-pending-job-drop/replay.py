#!/usr/bin/env python3
"""MIT. Static #115 pending-job drop proof; no captured instructions executed."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
sys.dont_write_bytecode = True
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
READER = ROOT / 'research/work-items/RE-007-node115-risk-mark-collect/verify.py'
spec = importlib.util.spec_from_file_location('reader', READER)
v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)
START, END = 0x29e0d90, 0x29e0ede
MD = Cs(CS_ARCH_X86, CS_MODE_64); MD.detail = True

def read(t, va, n):
    for sec in t.secs.values():
        if sec['type'] != 8 and sec['addr'] <= va and va+n <= sec['addr']+sec['size']:
            p=sec['offset']+va-sec['addr']; return t.blob[p:p+n]
    raise ValueError('unmapped range')

def uleb(data, pos):
    val=0
    for shift in range(0,70,7):
        if pos>=len(data): raise ValueError('truncated ULEB')
        b=data[pos];pos+=1;val|=(b&127)<<shift
        if b<128:return val,pos
    raise ValueError('oversize ULEB')

def lsda(data, ins, end=END):
    assert data[:3]==b'\xff\xff\x01'
    n,p=uleb(data,3);stop=p+n;assert stop<=len(data)
    rows=[]
    while p<stop:
        a,p=uleb(data,p);n,p=uleb(data,p);pad,p=uleb(data,p);action,p=uleb(data,p)
        lo,hi=START+a,START+a+n;landing=START+pad if pad else 0
        assert lo in ins and (hi in ins or hi==end) and START<=lo<hi<=end
        assert action==0 and (not landing or landing in ins)
        rows.append([lo,hi,landing,action])
    assert p==stop
    assert rows==[[START,0x29e0e67,0,0],[0x29e0e67,0x29e0e6c,0x29e0ea9,0],[0x29e0e6c,END,0,0]]
    return rows,data[:stop]

# All ownership-changing operations, guards, and allocator argument definitions.
CONTRACT = '''
29e0d99 mov rbx, rdi
29e0d9c cmp qword ptr [rdi + 0x20], 0
29e0da1 je 0x29e0db3
29e0da3 mov qword ptr [rbx + 0x38], 8
29e0dab mov qword ptr [rbx + 0x40], 0
29e0db3 mov rax, qword ptr [rbx]
29e0db6 test rax, rax
29e0db9 je 0x29e0e9f
29e0dbf cmp eax, 1
29e0dc2 jne 0x29e0e57
29e0dc8 mov r14, qword ptr [rbx + 8]
29e0dcc test r14, r14
29e0dcf je 0x29e0e9f
29e0dd5 mov r15, qword ptr [rbx + 0x18]
29e0dd9 dec r15
29e0df0 mov esi, 0x28
29e0df5 mov rdi, r14
29e0df8 xor edx, edx
29e0dfa call r12
29e0dfd dec r15
29e0e00 mov r14, r13
29e0e03 test r13, r13
29e0e06 je 0x29e0e9f
29e0e0c mov r13, qword ptr [r14 + 0x18]
29e0e10 mov qword ptr [rbx + 8], r13
29e0e14 test r13, r13
29e0e17 je 0x29e0e30
29e0e19 mov qword ptr [r13 + 0x20], 0
29e0e21 mov qword ptr [rbx + 0x18], r15
29e0e25 mov rax, qword ptr [r14]
29e0e28 test rax, rax
29e0e2b jne 0x29e0e44
29e0e2d jmp 0x29e0df0
29e0e30 mov qword ptr [rbx + 0x10], 0
29e0e38 mov qword ptr [rbx + 0x18], r15
29e0e3c mov rax, qword ptr [r14]
29e0e3f test rax, rax
29e0e42 je 0x29e0df0
29e0e44 mov rdi, qword ptr [r14 + 8]
29e0e48 shl rax, 3
29e0e4c lea rsi, [rax + rax*2]
29e0e50 xor edx, edx
29e0e52 call r12
29e0e57 mov r14, qword ptr [rbx + 8]
29e0e5b mov r15, qword ptr [rbx + 0x10]
29e0e5f mov rax, qword ptr [r15]
29e0e62 test rax, rax
29e0e65 je 0x29e0e6c
29e0e67 mov rdi, r14
29e0e6a call rax
29e0e6c mov rsi, qword ptr [r15 + 8]
29e0e70 test rsi, rsi
29e0e73 je 0x29e0e9f
29e0e75 mov rax, qword ptr [r15 + 0x10]
29e0e79 tzcnt rcx, rax
29e0e7e xor edx, edx
29e0e80 cmp rax, rsi
29e0e83 cmova edx, ecx
29e0e86 cmp rax, 0x11
29e0e8a cmovae edx, ecx
29e0e8d mov rdi, r14
29e0ea9 mov rbx, rax
29e0eac mov rsi, qword ptr [r15 + 8]
29e0eb0 test rsi, rsi
29e0eb3 je 0x29e0ed6
29e0eb5 mov rax, qword ptr [r15 + 0x10]
29e0eb9 tzcnt rcx, rax
29e0ebe xor edx, edx
29e0ec0 cmp rax, rsi
29e0ec3 cmova edx, ecx
29e0ec6 cmp rax, 0x11
29e0eca cmovae edx, ecx
29e0ecd mov rdi, r14
29e0ed6 mov rdi, rbx
29e0ed9 call 0x63f0a50
'''

def require(ins, text=CONTRACT):
    for line in text.strip().splitlines():
        a,mn,op=line.split(' ',2);i=ins[int(a,16)]
        assert (i.mnemonic,i.op_str)==(mn,op), line

def main():
    t=v.Target(); assert t.fde_extent(START)==END-START
    body=t.read(START,END-START); ins={i.address:i for i in MD.disasm(body,START)}
    assert sum(i.size for i in ins.values())==len(body)
    require(ins)
    edges=[]
    for i in ins.values():
        if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
            assert i.operands[0].imm in ins
            edges.append([hex(i.address),hex(i.operands[0].imm)])
    with v.TARGET.open('rb') as h:
        e=ELFFile(h);s=e.get_section_by_name('.eh_frame')
        c=CallFrameInfo(io.BytesIO(s.data()),s['sh_size'],s['sh_addr'],e.get_dwarf_info().structs,for_eh_frame=True)
        f=c._parse_entry_at(t._fdes[0][START]-s['sh_addr'])
        assert f['initial_location']==START and f['address_range']==END-START
        assert f.cie.augmentation_dict['LSDA_encoding']==27 and f.lsda_pointer==0x24bb44
        rows,raw=lsda(read(t,f.lsda_pointer,64),ins)
    sec=t.secs['.rela.dyn'];rel={}
    for p in range(sec['offset'],sec['offset']+sec['size'],24):
        off,info,add=struct.unpack_from('<QQq',t.blob,p)
        if off==0x64df4a0:
            assert off not in rel and info==8;rel[off]=add
    assert rel=={0x64df4a0:0x635de30}
    for a,mn in [(0x29e0ddc,'mov'),(0x29e0e99,'jmp'),(0x29e0ed0,'call')]:
        i=ins[a];assert i.mnemonic==mn
        mem=[o.mem for o in i.operands if o.type==X86_OP_MEM]
        assert len(mem)==1 and mem[0].base==X86_REG_RIP
        assert i.address+i.size+mem[0].disp==0x64df4a0
    require(ins,'29e0ddc mov r12, qword ptr [rip + 0x3afe6bd]')
    calls=[]
    for i in ins.values():
        if i.mnemonic!='call':continue
        owners=[r for r in rows if r[0]<=i.address and i.address+i.size<=r[1]]
        assert len(owners)==1
        calls.append([hex(i.address),i.op_str,hex(owners[0][2])])
    assert len(calls)==5
    # Bounded ownership xrefs, with complete FDE hashes retained for context.
    contexts={}
    for start,size in [(0x2951bf0,1618),(0x2a153d0,745)]:
        assert t.fde_extent(start)==size
        b=t.read(start,size); contexts[start]={i.address:i for i in MD.disasm(b,start)}
        assert sum(i.size for i in contexts[start].values())==size
    require(contexts[0x2951bf0],'''2951c65 mov qword ptr [rsp + 0xb0], 0
2951cf3 lea rbx, [rip + 0xc36d6]
2951cfa mov qword ptr [rax + rsi], rbx
2951cfe lea rbp, [rsp + 0xb0]
2951d06 mov qword ptr [rax + rsi + 8], rbp
29521c2 lea rdi, [rsp + 0xb0]
29521ca call 0x29e0d90''')
    require(contexts[0x2a153d0],'''2a153de mov rsi, qword ptr [rdi + 0x20]
2a153f6 mov qword ptr [rdi + 0x20], 0
2a15401 je 0x2a155cf
2a1542a call 0x29f9d30
2a15451 mov ebp, 1
2a15548 mov qword ptr [rbx], rbp
2a15550 mov qword ptr [rbx + 8], rax
2a15559 mov qword ptr [rbx + 0x10], rax
2a15562 mov qword ptr [rbx + 0x18], rax''')
    controls=[]
    def reject(name, fn):
        try:fn()
        except (AssertionError,ValueError,KeyError): controls.append(name)
        else:raise AssertionError('control survived: '+name)
    for a,index,name in [(0x29e0dbf,-1,'result tag'),(0x29e0e19,-5,'next backlink offset'),
      (0x29e0e30,-5,'tail offset'),(0x29e0e38,-1,'list length slot'),
      (0x29e0e48,-1,'element stride'),(0x29e0df0,1,'node allocation size'),
      (0x29e0e86,-1,'alignment threshold'),(0x29e0e8a,1,'unsigned alignment guard'),
      (0x29e0da3,-4,'closure pointer sentinel')]:
        b=bytearray(ins[a].bytes);b[index]^=1
        altered=dict(ins);altered.pop(a);altered.update({i.address:i for i in MD.disasm(bytes(b),a)})
        reject(name,lambda:require(altered))
    reject('truncated LSDA',lambda:lsda(raw[:-1],ins))
    reject('wrong LSDA encoding',lambda:lsda(b'\xfe'+raw[1:],ins))
    reject('missing landing boundary',lambda:lsda(raw,{a:i for a,i in ins.items() if a!=0x29e0ea9}))
    reject('shortened FDE',lambda:lsda(raw,ins,END-1))
    for a in [START+1,END]:reject('non-FDE '+hex(a),lambda a=a:t.fde_extent(a))
    result=dict(target_sha256=v.TARGET_SHA256,reader_sha256=v.sha(READER.read_bytes()),
      start=hex(START),end=hex(END),fde_va=hex(t._fdes[0][START]),body_sha256=v.sha(body),
      instructions=len(ins),branch_edges=edges,lsda_va=hex(f.lsda_pointer),lsda_hex=raw.hex(),
      lsda_rows=[[hex(x) for x in r] for r in rows],calls=calls,
      deallocator_slot='0x64df4a0',deallocator_relative_target='0x635de30',
      context_fdes=[dict(start=hex(a),end=hex(a+t.fde_extent(a)),sha256=v.sha(t.read(a,t.fde_extent(a)))) for a in contexts],
      controls=controls,capstone=capstone.__version__)
    chosen={int(line.split()[0],16) for line in CONTRACT.strip().splitlines()}
    chosen|={0x29e0ddc,0x29e0e99,0x29e0ed0}
    excerpt='va\tbytes\tmnemonic\toperands\n'+''.join(f'{a:#x}\t{ins[a].bytes.hex()}\t{ins[a].mnemonic}\t{ins[a].op_str}\n' for a in sorted(chosen))
    if '--write' in sys.argv:
        (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
        (HERE/'selected.tsv').write_text(excerpt, encoding="utf-8")
    else:
        assert json.loads((HERE/'observations.json').read_text(encoding="utf-8"))==result
        assert (HERE/'selected.tsv').read_text(encoding="utf-8")==excerpt
    print(f'PASS #115 pending-job drop: {len(body)} bytes, {len(ins)} instructions, {len(edges)} direct CFG edges, 3 LSDA rows, all 5 calls assigned; {len(controls)} corruption/boundary controls')
    print('One dynamic drop call has local cleanup; normal tail-free and unwind free resolve to the same RELATIVE target. Join job/callback/drop association checked.')
    print('Static-only; dynamic vtable targets, allocator internals and all five mark-collect extent mismatches remain unresolved.')
if __name__=='__main__':main()
