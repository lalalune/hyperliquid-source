#!/usr/bin/env python3
"""MIT. Static join exception ownership; never execute captured instructions."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
sys.dont_write_bytecode = True
import capstone
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
READER = ROOT/'research/work-items/RE-007-i3916-risk-ownership-pending-job-drop/replay.py'
spec=importlib.util.spec_from_file_location('prior',READER)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
JOIN,HELPER=0x2951bf0,0x5bc0aa0
EXTENTS={JOIN:1618,HELPER:159}
ROWS={JOIN:[
(0x2951cb9,0x2951cc5,0x2952195,0),(0x2951d96,0x2951dad,0x2952156,3),
(0x2951dee,0x2951df6,0x295219a,0),(0x2951e00,0x2951e0b,0x295219c,0),
(0x2951e3a,0x2951e3f,0x295219a,0),(0x2951e8f,0x2951e95,0x29521dd,0),
(0x2951f6d,0x2951f87,0x2952154,0),(0x2951f87,0x2952011,0,0),
(0x2952011,0x2952016,0x295211d,0),(0x2952080,0x295208b,0x2952195,0),
(0x2952090,0x29520a9,0x29521dd,0),(0x29520ae,0x29520bf,0x295211b,0),
(0x29520c4,0x29520d1,0x29521a4,0),(0x29520d6,0x2952107,0x2952195,0),
(0x295210c,0x2952119,0x2952152,0),(0x295217f,0x2952193,0x2952195,0),
(0x29521a7,0x29521b1,0x29521d1,1),(0x29521b3,0x29521cf,0x29521d7,1),
(0x29521cf,0x2952242,0,0)],
HELPER:[(0x5bc0aa0,0x5bc0ac1,0,0),(0x5bc0ac1,0x5bc0acb,0x5bc0acd,0),
(0x5bc0ad8,0x5bc0add,0x5bc0b0f,1),(0x5bc0add,0x5bc0b3f,0,0)]}
SLOTS={0x64df4a0:0x635de30,0x64df4c0:0x1680cab,0x64dfe88:0x5bb19f0,
0x64dfe90:0x6500090,0x64e6ca0:0x5bbebc0,0x64e6cb0:0x5bbbb60,0x64e6cb8:HELPER}
# Explicit semantic assertions, distinct from whole-body digest/snapshot checks.
CONTRACT='''
2951c05 mov r14, rdx
2951c41 mov qword ptr [rsp + 0x100], rax
2951c49 mov qword ptr [rsp + 0x108], 0
2951da8 call 0x29f9d30
2951db7 movaps xmmword ptr [rsp + 0x20], xmm0
2951dbc mov qword ptr [rsp + 0x30], rax
2951f82 call 0x29f9d30
295211b jmp 0x295219c
295211d mov rbx, rax
2952124 xor ebp, ebp
2952129 je 0x29521b3
2952150 jmp 0x29521b3
2952152 jmp 0x29521a4
2952154 jmp 0x29521a4
2952156 mov rdi, rax
295215f mov rcx, rdx
2952169 lock dec qword ptr [rdx]
295217f mov rdi, r14
2952182 lea rsi, [rsp + 0x100]
295218a mov rdx, rax
2952193 ud2
2952195 mov rbx, rax
2952198 jmp 0x29521c2
295219a jmp 0x295219c
295219c mov rbx, rax
295219f mov bpl, 1
29521a2 jmp 0x29521b3
29521a4 mov rbx, rax
29521a7 lea rdi, [rsp + 0x40]
29521ac call 0x29ea530
29521b1 xor ebp, ebp
29521b3 lea rdi, [rsp + 0x20]
29521b8 call 0x2e4bc60
29521bd test bpl, bpl
29521c0 je 0x29521e5
29521c2 lea rdi, [rsp + 0xb0]
29521ca call 0x29e0d90
29521cf jmp 0x29521e5
29521dd mov rbx, rax
29521e0 test r14, r14
29521e3 jne 0x29521ed
29521e5 mov rdi, rbx
29521e8 call 0x63f0a50
5bc0aa5 mov r14, rcx
5bc0aa8 mov rbx, rdx
5bc0aab mov rax, qword ptr [rsi + 8]
5bc0aaf cmp rax, 3
5bc0ab3 jne 0x5bc0ac1
5bc0ab5 mov rdi, rbx
5bc0ab8 mov rsi, r14
5bc0ac1 add rsi, 8
5bc0acb jmp 0x5bc0ab5
5bc0acd mov r15, rax
5bc0ad0 mov rax, qword ptr [r14]
5bc0ad3 test rax, rax
5bc0ad6 je 0x5bc0add
5bc0ad8 mov rdi, rbx
5bc0adb call rax
5bc0add mov rsi, qword ptr [r14 + 8]
5bc0ae1 test rsi, rsi
5bc0ae4 je 0x5bc0b07
5bc0ae6 mov rax, qword ptr [r14 + 0x10]
5bc0aea tzcnt rcx, rax
5bc0aef xor edx, edx
5bc0af1 cmp rax, rsi
5bc0af4 cmova edx, ecx
5bc0af7 cmp rax, 0x11
5bc0afb cmovae edx, ecx
5bc0afe mov rdi, rbx
5bc0b07 mov rdi, r15
5bc0b0a call 0x63f0a50
5bc0b0f mov rsi, qword ptr [r14 + 8]
5bc0b13 test rsi, rsi
5bc0b16 je 0x5bc0b39
5bc0b18 mov rax, qword ptr [r14 + 0x10]
5bc0b1c tzcnt rcx, rax
5bc0b21 xor edx, edx
5bc0b23 cmp rax, rsi
5bc0b26 cmova edx, ecx
5bc0b29 cmp rax, 0x11
5bc0b2d cmovae edx, ecx
5bc0b30 mov rdi, rbx
'''
def require(ins):
    for line in CONTRACT.strip('\n').splitlines():
        parts=line.split(' ',2)
        addr,mn,op=parts if len(parts)==3 else [*parts,'']
        # Capstone includes 'lock' in the mnemonic.
        if mn=='lock': mn,op='lock dec',op.removeprefix('dec ')
        i=ins[int(addr,16)];assert (i.mnemonic,i.op_str)==(mn,op),line

def parse_lsda(data,start,ins):
    assert data[:2]==bytes.fromhex('ff9b')
    offset,p=m.uleb(data,2);base=p+offset
    assert base<len(data) and data[p]==1;p+=1
    length,p=m.uleb(data,p);end=p+length;assert end<=base
    rows=[]
    while p<end:
        lo,p=m.uleb(data,p);size,p=m.uleb(data,p);pad,p=m.uleb(data,p);action,p=m.uleb(data,p)
        lo+=start;hi=lo+size;pad=pad+start if pad else 0
        assert lo in ins and (hi in ins or hi==start+EXTENTS[start])
        assert lo<hi<=start+EXTENTS[start] and (not pad or pad in ins)
        rows.append((lo,hi,pad,action))
    assert p==end and rows==ROWS[start]
    # Signed LEB filters: -1 (0x7f), then catch-all filter +1 for join.
    actions=b'\x7f\x00\x01\x00' if start==JOIN else b'\x7f\x00'
    assert data[end:end+len(actions)]==actions
    if start==JOIN: assert data[base-4:base]==b'\0'*4
    assert data[base]==0  # empty negative-filter specification
    return rows,data[:base+1],end

def main():
    t=m.v.Target();allins={};records=[];controls=[]
    with m.v.TARGET.open('rb') as h:
        elf=ELFFile(h);sec=elf.get_section_by_name('.eh_frame')
        cfi=CallFrameInfo(io.BytesIO(sec.data()),sec['sh_size'],sec['sh_addr'],elf.get_dwarf_info().structs,for_eh_frame=True)
        for start,size in EXTENTS.items():
            assert t.fde_extent(start)==size
            body=t.read(start,size);ins={i.address:i for i in m.MD.disasm(body,start)}
            assert sum(i.size for i in ins.values())==size
            allins.update(ins)
            branches=[]
            for i in ins.values():
                if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
                    assert i.operands[0].imm in ins
                    branches.append([hex(i.address),hex(i.operands[0].imm)])
            f=cfi._parse_entry_at(t._fdes[0][start]-sec['sh_addr'])
            assert f['initial_location']==start and f['address_range']==size
            assert f.cie.augmentation_dict['LSDA_encoding']==27
            rows,raw,action_offset=parse_lsda(m.read(t,f.lsda_pointer,256),start,ins)
            calls=[]
            for i in ins.values():
                if i.mnemonic!='call':continue
                owners=[r for r in rows if r[0]<=i.address and i.address+i.size<=r[1]]
                assert len(owners)<=1
                calls.append(dict(va=hex(i.address),operand=i.op_str,
                    landing=hex(owners[0][2]) if owners else None,action=owners[0][3] if owners else None))
            records.append(dict(start=hex(start),end=hex(start+size),body_sha256=m.v.sha(body),
                fde_va=hex(t._fdes[0][start]),instructions=len(ins),branches=branches,
                lsda_va=hex(f.lsda_pointer),lsda_hex=raw.hex(),actions_offset=action_offset,
                rows=[[hex(a),hex(b),hex(c),d] for a,b,c,d in rows],calls=calls))
            def reject(name,fn):
                try:fn()
                except (AssertionError,ValueError,KeyError,IndexError):controls.append(name)
                else:raise AssertionError('surviving control '+name)
            reject(hex(start)+' truncated LSDA',lambda:parse_lsda(raw[:-1],start,ins))
            altered=bytearray(raw);altered[action_offset]^=1
            reject(hex(start)+' wrong filter',lambda:parse_lsda(altered,start,ins))
            altered=bytearray(raw);altered[5]^=1
            reject(hex(start)+' changed first range',lambda:parse_lsda(altered,start,ins))
            altered=bytearray(raw);altered[-1]=1
            reject(hex(start)+' nonempty exception specification',lambda:parse_lsda(altered,start,ins))
            landing=next(r[2] for r in rows if r[2])
            reject(hex(start)+' missing landing',lambda:parse_lsda(raw,start,{a:i for a,i in ins.items() if a!=landing}))
            reject(hex(start)+' non-FDE',lambda:t.fde_extent(start+1))
    require(allins)
    sec=t.secs['.rela.dyn'];rel={}
    for p in range(sec['offset'],sec['offset']+sec['size'],24):
        off,info,add=struct.unpack_from('<QQq',t.blob,p)
        if off in SLOTS:assert info==8 and off not in rel;rel[off]=add
    assert rel==SLOTS,rel
    refs={}
    for a in [0x2952159,0x2952162,0x295218d,0x29521d1,0x29521d7,
              0x5bc0abb,0x5bc0ac5,0x5bc0b01,0x5bc0b33,0x5bc0b39]:
        i=allins[a];ops=[o for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP]
        assert len(ops)==1;slot=i.address+i.size+ops[0].mem.disp
        assert slot in SLOTS;refs[hex(a)]=[hex(slot),hex(rel[slot])]
    assert refs['0x295218d'][1]==hex(HELPER)
    assert refs['0x5bc0abb'][1]==hex(0x5bbebc0)
    assert refs['0x5bc0ac5'][1]==hex(0x5bbbb60)
    for a in [0x295219f,0x29521a7,0x29521b3,0x29521c0,0x5bc0aaf,0x5bc0ac1,0x5bc0af7,0x5bc0ad6]:
        i=allins[a];raw=bytearray(i.bytes);raw[-1]^=1
        altered=dict(allins);altered.pop(a);altered.update({x.address:x for x in m.MD.disasm(bytes(raw),a)})
        reject(hex(a)+' altered contract',lambda:require(altered))
    result=dict(target_sha256=m.v.TARGET_SHA256,readers={str(p.relative_to(ROOT)):m.v.sha(p.read_bytes()) for p in [READER,m.READER,ROOT/'src/net-utils/vendor/rayon-core-1.12.1/src/join/mod.rs']},
        capstone=capstone.__version__,fdes=records,relative_relocations={hex(a):hex(b) for a,b in rel.items()},checked_references=refs,controls=controls)
    selected=[i for a,i in sorted(allins.items()) if a>=HELPER or 0x295211b<=a<=0x29521e8 or any(line.startswith(f'{a:x} ') for line in CONTRACT.splitlines())]
    excerpt='va\tbytes\tmnemonic\toperands\n'+''.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str}'.rstrip()+'\n' for i in selected)
    if '--write' in sys.argv:
        (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(HERE/'selected.tsv').write_text(excerpt, encoding="utf-8")
    else:
        assert json.loads((HERE/'observations.json').read_text(encoding="utf-8"))==result
        assert (HERE/'selected.tsv').read_text(encoding="utf-8")==excerpt
    print(f'PASS #115 join/helper: 2 complete FDEs, 1777 bytes, 23 LSDA rows, {sum(len(r["calls"]) for r in records)} calls classified, 7 RELATIVE slots, {len(controls)} controls')
    print('Static ownership only; no captured execution, no byte identity claim, original trial comparisons unchanged; no catalogue ownership claim.')
if __name__=='__main__':main()
