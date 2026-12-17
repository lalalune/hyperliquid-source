#!/usr/bin/env python3
"""MIT. Static #115 linked-ID union, reciprocal write and allocation evidence."""
import bisect
import hashlib
import json
from pathlib import Path
import struct
import sys
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START = 0x58edb20
WINDOWS = [(START,0x58edc17),(0x58ede1a,0x58edf4e),
           (0x58ee191,0x58ee29b),(0x58ee1bb,0x58ee1e4),
           (0x58ede69,0x58ede90),(0x43bbcd0,0x43bbd34)]
# Overlapping windows are merged below, so retained bytes are counted once.
FACTS = {
 0x58edb2e:'mov qword ptr [rsp + 8], rcx',
 0x58edb4f:'mov qword ptr [rsp + 0x68], rdx',
 0x58edb57:'call 0x4ef4010',
 0x58edb80:'jae 0x58ee2b0',
 0x58edb9a:'jae 0x58ede1a',
 0x58edbb6:'je 0x58ede1a',
 0x58edbec:'jne 0x58ede1a',
 0x58edbf2:'add rbx, 0x20',
 0x58edbfb:'mov rbp, qword ptr [rdx + 8]',
 0x58edbff:'mov r14, qword ptr [rdx + 0x10]',
 0x58edc06:'jne 0x58ee1e4',
 0x58edc0c:'mov rsi, qword ptr [rdx]',
 0x58edc0f:'mov rdi, rbp',
 0x58edc12:'jmp 0x58ee19b',
 0x58ede1f:'mov rdi, qword ptr [rax + 8]',
 0x58ede23:'mov r14, qword ptr [rax + 0x10]',
 0x58ede27:'lea rcx, [r14*8]',
 0x58ede38:'mov rsi, qword ptr [rax]',
 0x58ede43:'je 0x58ee19b',
 0x58ede49:'mov qword ptr [rsp + 0x50], rsi',
 0x58ede4e:'add qword ptr [rsp + 0x18], rdi',
 0x58ede5a:'mov qword ptr [rsp + 0x20], rdi',
 0x58ede70:'xor ecx, ecx',
 0x58ede72:'cmp dword ptr [rax], 2',
 0x58ede75:'sete cl',
 0x58ede78:'lea rax, [rax + rcx*8]',
 0x58ede7c:'mov qword ptr [rax + 0x10], 1',
 0x58ede84:'mov rcx, qword ptr [rsp + 0x68]',
 0x58ede89:'mov qword ptr [rax + 0x18], rcx',
 0x58ede95:'add rbx, 8',
 0x58ede99:'cmp rbx, qword ptr [rsp + 0x18]',
 0x58edea2:'je 0x58ee191',
 0x58edea8:'mov r13, qword ptr [rbx]',
 0x58edec5:'mov rsi, r13',
 0x58edec8:'call 0x4ef4010',
 0x58ededa:'jae 0x58ee29b',
 0x58edef4:'jae 0x58ede90',
 0x58edf0c:'je 0x58ede90',
 0x58edf3f:'jne 0x58ede90',
 0x58edf45:'add rax, 0x20',
 0x58edf49:'jmp 0x58ede7c',
 0x58ee191:'mov rdi, qword ptr [rsp + 0x20]',
 0x58ee196:'mov rsi, qword ptr [rsp + 0x50]',
 0x58ee19b:'test rsi, rsi',
 0x58ee19e:'je 0x58ee1ac',
 0x58ee1a0:'shl rsi, 3',
 0x58ee1a4:'xor edx, edx',
 0x58ee1c9:'cmp dword ptr [rax], 2',
 0x58ee1cc:'sete cl',
 0x58ee1cf:'lea rbx, [rax + rcx*8]',
 0x58ee1de:'je 0x58edc0c',
 0x58ee1e4:'lea rax, [r14*8]',
 0x58ee1f9:'add rax, rbp',
 0x58ee1fc:'mov qword ptr [rsp + 0x10], rax',
 0x58ee201:'lea rdi, [rbx + 0x30]',
 0x58ee205:'mov r13, qword ptr [rbx + 0x40]',
 0x58ee210:'mov qword ptr [rax + r13*8], r12',
 0x58ee214:'inc r13',
 0x58ee217:'mov qword ptr [rbx + 0x40], r13',
 0x58ee21b:'cmp rbp, qword ptr [rsp + 0x10]',
 0x58ee220:'je 0x58ee277',
 0x58ee222:'mov r12, qword ptr [rbp]',
 0x58ee226:'add rbp, 8',
 0x58ee22a:'mov rax, qword ptr [rbx + 0x38]',
 0x58ee22e:'lea rcx, [r13*8]',
 0x58ee236:'xor edx, edx',
 0x58ee240:'cmp rcx, rdx',
 0x58ee243:'je 0x58ee260',
 0x58ee245:'cmp qword ptr [rax + rdx], r12',
 0x58ee249:'lea rdx, [rdx + 8]',
 0x58ee24d:'jne 0x58ee240',
 0x58ee24f:'jmp 0x58ee21b',
 0x58ee260:'cmp r13, qword ptr [rdi]',
 0x58ee263:'jne 0x58ee210',
 0x58ee26e:'mov rax, qword ptr [rbx + 0x38]',
 0x58ee275:'jmp 0x58ee210',
 0x58ee285:'mov rsi, qword ptr [rax]',
 0x58ee290:'jne 0x58ede49',
 0x43bbcdd:'lea rax, [rsi + rsi]',
 0x43bbcf6:'mov r8d, 8',
 0x43bbcfc:'mov r9d, 8',
 0x43bbd05:'call 0x43bd550',
 0x43bbd15:'mov qword ptr [rbx + 8], rax',
 0x43bbd19:'mov qword ptr [rbx], r14',
}
def check(ok, msg):
    if not ok: raise AssertionError(msg)
def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(hashlib.sha256(data).hexdigest()==PIN,'target SHA256')
    secs=sections(data)
    def get(va,n):
        s=next(s for s in secs if s['type']!=8 and s['address']<=va and va+n<=s['address']+s['size'])
        off=s['offset']+va-s['address']; return data[off:off+n]
    _,fs=eh_frame_records(data,secs); fs.sort(key=lambda f:f['start'])
    starts=[f['start'] for f in fs]
    dec=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); dec.detail=True
    cache={}
    def body(start):
        if start not in cache:
            f=next(f for f in fs if f['start']==start)
            rr=list(dec.disasm(get(start,f['end']-start),start))
            check(sum(r.size for r in rr)==f['end']-start,'complete FDE decode')
            cache[start]={r.address:r for r in rr}
        return cache[start]
    rows=body(START)
    check(next(f['end'] for f in fs if f['start']==START)==0x58ee311,'FDE end')
    def semantic(getter):
        for va,want in FACTS.items():
            r=next(dec.disasm(getter(va,15),va,count=1),None)
            check(r is not None and r.mnemonic+' '+r.op_str==want,f'anchor {va:#x} expected {want}')
    semantic(get)
    mutations=[]
    for va in FACTS:
        r=next(dec.disasm(get(va,15),va,count=1)); at=va+r.size-1
        def overlay(a,n):
            out=bytearray(get(a,n))
            if a<=at<a+n: out[at-a]^=1
            return bytes(out)
        try: semantic(overlay)
        except AssertionError: mutations.append(hex(at))
        else: raise AssertionError(f'mutation survived {va:#x}')
    relsec=next(s for s in secs if s['name']=='.rela.dyn')
    relocs={a:(i,v) for a,i,v in struct.iter_unpack('<QQq',data[relsec['offset']:relsec['offset']+relsec['size']])}
    bindings=[]
    for at,slot,target in [(0x58ee268,0x64e5048,0x43bbcd0),(0x58ee1a6,0x64df4a0,0x635de30)]:
        r=rows[at]; op=r.operands[0]
        check(r.mnemonic=='call' and op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP and at+r.size+op.mem.disp==slot,'RIP call slot')
        check(relocs[slot]==(8,target),'relative binding')
        bindings.append([hex(at),hex(slot),hex(target)])
    graph={}
    for va,r in rows.items():
        if r.mnemonic in ('ret','ud2','int3'): graph[va]=[]
        elif r.mnemonic.startswith('j'):
            check(r.operands[0].type==X86_OP_IMM,'direct CFG')
            graph[va]=[r.operands[0].imm]
            if r.mnemonic!='jmp': graph[va].append(va+r.size)
        else: graph[va]=[va+r.size]
    def reachable(start,end,cut=None):
        todo=[start]; seen=set()
        while todo:
            a=todo.pop()
            if a==cut or a in seen: continue
            if a==end:return True
            seen.add(a);todo.extend(x for x in graph.get(a,[]) if x in graph)
        return False
    check([a for a,r in rows.items() if r.mnemonic=='ret']==[0x58ee1ba],'sole RET')
    check(reachable(START,0x58ee1ba),'reachable RET')
    check(not reachable(START,0x58ee1ba,0x58ee19b),'capacity guard dominates return')
    check(reachable(0x58ede1a,0x58ede7c,0x58ee210),'reciprocal write reachable without destination append')
    check(not reachable(0x58edea8,0x58ee222),'no return from reciprocal pass to union')
    def path(start,end,choices):
        seq=[]; a=start
        while a!=end:
            check(len(seq)<250,'bounded CFG path');seq.append(a)
            es=graph[a];check(bool(es),'path terminal')
            # Prefer fallthrough on conditional branches.
            a=choices.get(a,es[-1]);check(a in es,'selected edge')
        return [hex(x) for x in seq+[end]]
    paths={
      'empty_input_found':path(0x58edbf6,0x58ee1ba,{0x58ee19e:0x58ee1ac}),
      'empty_input_absent':path(0x58ede1a,0x58ee1ba,{0x58ede43:0x58ee19b,0x58ee19e:0x58ee1ac}),
      'nonmatching_destination_scan_step':path(0x58ee245,0x58ee240,{0x58ee24d:0x58ee240}),
      'duplicate_skips_append':path(0x58ee222,0x58ee21b,{}),
      'new_id_empty_destination':path(0x58ee222,0x58ee21b,{0x58ee243:0x58ee260,0x58ee263:0x58ee210}),
      'new_id_requires_growth':path(0x58ee222,0x58ee21b,{0x58ee243:0x58ee260}),
      'append_then_reciprocate':path(0x58ee277,0x58edea8,{0x58ee290:0x58ede49}),
      'absent_destination_still_reciprocates':path(0x58ede1a,0x58edea8,{}),
      'reciprocal_slab_hit':path(0x58edea8,0x58ede90,{}),
      'reciprocal_slab_absent':path(0x58edea8,0x58ede90,{0x58edef4:0x58ede90}),
      'free_nonzero_capacity':path(0x58ee191,0x58ee1ba,{}),
    }
    merged=[]
    for lo,hi in sorted(WINDOWS):
        if merged and lo<=merged[-1][1]: merged[-1][1]=max(hi,merged[-1][1])
        else: merged.append([lo,hi])
    windows=[]
    for lo,hi in merged:
        f=fs[bisect.bisect_right(starts,lo)-1]
        rr=[r for a,r in body(f['start']).items() if lo<=a<hi]
        check(rr[0].address==lo and rr[-1].address+rr[-1].size==hi,'window boundary')
        windows.append({'start':hex(lo),'end':hex(hi),'rows':[[hex(r.address),r.bytes.hex(),r.mnemonic+' '+r.op_str] for r in rr]})
    text=next(s for s in secs if s['name']=='.text'); blob=data[text['offset']:text['offset']+text['size']]
    xrefs=[]; rejected=[]
    for op in (0xe8,0xe9):
        p=blob.find(bytes([op]))
        while p>=0:
            va=text['address']+p
            if p+5<=len(blob) and va+5+struct.unpack_from('<i',blob,p+1)[0]==START:
                f=fs[bisect.bisect_right(starts,va)-1]
                if va<f['end'] and va in body(f['start']):
                    r=body(f['start'])[va]
                    check(r.mnemonic in ('call','jmp') and r.operands[0].type==X86_OP_IMM and r.operands[0].imm==START,'xref decode')
                    xrefs.append([hex(va),hex(f['start']),hex(f['end'])])
                else: rejected.append(hex(va))
            p=blob.find(bytes([op]),p+1)
    check({'0x58f8969','0x58f8c6e'}<=set(x[0] for x in xrefs),'upstream handoffs')
    fdes=[]
    for start in [START,0x43bbcd0]:
        f=next(f for f in fs if f['start']==start)
        fdes.append({**{k:hex(f[k]) for k in ('start','end','fde','cie')},'sha256':hashlib.sha256(get(start,f['end']-start)).hexdigest()})
    record={'target_sha256':PIN,'capstone':capstone.__version__,'fdes':fdes,'windows':windows,'call_bindings':bindings,'direct_xrefs':sorted(xrefs),'rejected_candidates':rejected,'boundary_paths':paths,'semantic_mutations_rejected':mutations,'normal_return_dominator':'0x58ee19b','branch_edges':{hex(a):[hex(x) for x in graph[a]] for a,r in rows.items() if r.mnemonic.startswith('j')}}
    if '--write' in sys.argv:(HERE/'observations.json').write_text(json.dumps(record,indent=2)+'\n')
    else:check(record==json.loads((HERE/'observations.json').read_text()),'record replay')
    print(json.dumps({'target_sha256':PIN,'fdes':fdes,'selected_bytes':sum(hi-lo for lo,hi in merged),'instructions':sum(len(w['rows']) for w in windows),'anchors':len(FACTS),'corruptions_rejected':len(mutations),'boundary_paths':len(paths),'direct_xrefs':sorted(xrefs),'result':'PASS: static evidence only; no execution, whole-function identity or gate claim'},indent=2))
if __name__=='__main__':main()
