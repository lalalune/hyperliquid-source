#!/usr/bin/env python3
"""Static, digest-bound modify post-placement ownership evidence. MIT.
No target execution or emulation; Capstone decoding and normal CFG queries only.
"""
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
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Full filter, singleton handoff, final handoff/cleanup, predicate return rules,
# successful modify caller. All intervals are original ELF VAs, half-open.
WINDOWS = [
    (0x58f87f0, 0x58f8979),
    (0x58f8c1b, 0x58f8c9b),
    (0x58ec190, 0x58ec248),
    (0x58ec43e, 0x58ec464),
    (0x555fcb5, 0x555fd7a),
]
FUNCTIONS = [0x58f87f0, 0x58ec190, 0x555f0d0]
# Independent semantic assertions used by corruption tests, not body hashes.
FACTS = {
    0x58f8809: 'mov rax, qword ptr [rcx + 0x10]',
    0x58f8812: 'mov rax, qword ptr [rcx + 0x18]',
    0x58f881b: 'mov rax, qword ptr [rcx + 0x20]',
    0x58f8824: 'mov rax, qword ptr [rcx + 0x28]',
    0x58f882d: 'mov rax, qword ptr [rcx + 0x30]',
    0x58f8836: 'mov rax, qword ptr [rcx + 0x38]',
    0x58f8844: 'mov rbp, qword ptr [rcx + 0x40]',
    0x58f884b: 'je 0x58f88ae',
    0x58f8875: 'mov rdx, qword ptr [rax + rbx*8]',
    0x58f8893: 'call 0x58ec190',
    0x58f8898: 'cmp dl, 2',
    0x58f889b: 'je 0x58f88b2',
    0x58f889d: 'inc rbx',
    0x58f88a7: 'jne 0x58f8870',
    0x58f88b2: 'lea r12, [rbx + 1]',
    0x58f88b9: 'jae 0x58f890d',
    0x58f88c0: 'inc r12',
    0x58f88ca: 'je 0x58f890d',
    0x58f88d1: 'mov rdx, qword ptr [rax + r12*8]',
    0x58f88f1: 'call 0x58ec190',
    0x58f88f6: 'cmp dl, 2',
    0x58f88f9: 'je 0x58f88c0',
    0x58f8900: 'mov rax, qword ptr [rcx + r12*8]',
    0x58f8904: 'mov qword ptr [rcx + rbx*8], rax',
    0x58f8908: 'inc rbx',
    0x58f8912: 'cmp qword ptr [rsp + 0x58], 1',
    0x58f8922: 'jne 0x58f896e',
    0x58f8938: 'mov rcx, qword ptr [rsp + 0x60]',
    0x58f893d: 'mov qword ptr [rax], rcx',
    0x58f8940: 'mov qword ptr [rsp + 0x10], 1',
    0x58f8949: 'mov qword ptr [rsp + 0x18], rax',
    0x58f894e: 'mov qword ptr [rsp + 0x20], 1',
    0x58f8964: 'mov rdx, qword ptr [rsp + 0x50]',
    0x58f8969: 'call 0x58edb20',
    0x58f896e: 'test byte ptr [rsp + 0x48], 1',
    0x58f8973: 'je 0x58f8c48',
    0x58f8c39: 'mov rdx, qword ptr [rsp + 0x60]',
    0x58f8c3e: 'mov rcx, qword ptr [rsp + 0x68]',
    0x58f8c43: 'call 0x58e48e0',
    0x58f8c48: 'mov qword ptr [rsp + 0x10], rbp',
    0x58f8c4d: 'mov rax, qword ptr [rsp + 0x30]',
    0x58f8c52: 'mov qword ptr [rsp + 0x18], rax',
    0x58f8c57: 'mov qword ptr [rsp + 0x20], rbx',
    0x58f8c69: 'mov rdx, qword ptr [rsp + 0x60]',
    0x58f8c6e: 'call 0x58edb20',
    0x58f8c73: 'mov rsi, qword ptr [r15 + 0x58]',
    0x58f8c7a: 'jle 0x58f8c8c',
    0x58f8c7c: 'mov rdi, qword ptr [r15 + 0x60]',
    0x58f8c80: 'shl rsi, 5',
    0x58ec1af: 'call 0x4ef4010',
    0x58ec1da: 'mov r10b, 2',
    0x58ec1fe: 'je 0x58ec44d',
    0x58ec232: 'cmp ecx, 0xffff',
    0x58ec238: 'setne r10b',
    0x58ec240: 'add r10b, r10b',
    0x58ec44a: 'mov r10b, 1',
    0x58ec44d: 'mov edx, r10d',
    0x58ec45f: 'mov r10b, 2',
    0x555fcbf: 'jne 0x555fdd1',
    0x555fd0e: 'je 0x555ff2d',
    0x555fd24: 'je 0x555fd6e',
    0x555fd36: 'mov edx, 0xb8',
    0x555fd3b: 'lea rsi, [rsp + 0x448]',
    0x555fd61: 'lea rcx, [rsp + 0x690]',
    0x555fd69: 'call 0x58f87f0',
}


def require(ok, why):
    if not ok:
        raise AssertionError(why)


def main():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN, 'target digest')
    secs = sections(data)
    def get(va, size):
        matches = [s for s in secs if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
        require(len(matches) == 1, f'VA mapping {va:#x}')
        s = matches[0]
        return data[s['offset'] + va-s['address']:s['offset'] + va-s['address'] + size]
    _, fs = eh_frame_records(data, secs)
    fs.sort(key=lambda f: f['start'])
    starts = [f['start'] for f in fs]
    dec = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    dec.detail = True
    cache = {}
    def body(start):
        if start not in cache:
            f = next(f for f in fs if f['start'] == start)
            rows = list(dec.disasm(get(start, f['end']-start), start))
            require(rows[-1].address + rows[-1].size == f['end'], 'complete FDE decode')
            cache[start] = {r.address:r for r in rows}
        return cache[start]
    def semantic(getter):
        for va, want in FACTS.items():
            rows = list(dec.disasm(getter(va, 15), va, count=1))
            require(len(rows) == 1 and (rows[0].mnemonic + ' ' + rows[0].op_str) == want, f'fact {va:#x}: {want}')
    semantic(get)
    relsec = next(s for s in secs if s['name'] == '.rela.dyn')
    relocs = {}
    for off in range(relsec['offset'], relsec['offset']+relsec['size'],24):
        va,info,addend = struct.unpack_from('<QQq',data,off)
        relocs[va] = (info,addend)
    relocation_facts = {}
    for at,slot,target in ((0x58f8929,0x64df480,0x6355830),
                           (0x58f8c86,0x64df4a0,0x635de30)):
        r = next(dec.disasm(get(at,15),at,count=1))
        require(r.mnemonic == 'call' and r.operands[0].type == X86_OP_MEM and
                r.operands[0].mem.base == X86_REG_RIP and
                r.address+r.size+r.operands[0].mem.disp == slot,'slot instruction')
        require(relocs[slot] == (8,target),'RELATIVE binding')
        relocation_facts[hex(at)] = [hex(slot),8,hex(target)]
    info,addend = relocs[0x64df508]
    require(info & 0xffffffff == 6 and addend == 0,'memcpy GLOB_DAT')
    dynsym = next(s for s in secs if s['name']=='.dynsym')
    dynstr = next(s for s in secs if s['name']=='.dynstr')
    nameoff = struct.unpack('<I',get(dynsym['address']+(info>>32)*24,4))[0]
    require(get(dynstr['address']+nameoff,7)==b'memcpy\0','memcpy symbol')
    r = next(dec.disasm(get(0x555fd43,15),0x555fd43,count=1))
    require(r.mnemonic=='call' and r.operands[0].type==X86_OP_MEM and
            r.operands[0].mem.base==X86_REG_RIP and
            r.address+r.size+r.operands[0].mem.disp==0x64df508,'caller memcpy slot')
    relocation_facts['0x555fd43'] = ['0x64df508',6,'memcpy']
    fde_records = []
    for start in FUNCTIONS:
        f = next(f for f in fs if f['start'] == start)
        body(start)
        fde_records.append({**{k:hex(f[k]) for k in ('start','end','fde','cie')}, 'sha256':hashlib.sha256(get(start,f['end']-start)).hexdigest()})
    windows = []
    for lo, hi in WINDOWS:
        f = fs[bisect.bisect_right(starts,lo)-1]
        rows = [r for va,r in body(f['start']).items() if lo <= va < hi]
        require(rows[0].address == lo and rows[-1].address + rows[-1].size == hi, 'instruction boundaries')
        windows.append({'start':hex(lo),'end':hex(hi),'rows':[[hex(r.address),r.bytes.hex(),r.mnemonic+' '+r.op_str] for r in rows]})
    # Exact normal CFG for the filter; no indirect jumps or hidden calls.
    rows = body(0x58f87f0)
    graph = {}
    for va,r in rows.items():
        if not 0x58f87f0 <= va < 0x58f890d:
            continue
        fall = va + r.size
        if r.mnemonic.startswith('j'):
            require(r.operands[0].type == X86_OP_IMM, 'direct filter CFG')
            dest = r.operands[0].imm
            graph[va] = [dest] if r.mnemonic == 'jmp' else [fall,dest]
        else:
            require(r.mnemonic != 'ret', 'filter has no return')
            graph[va] = [fall]
        if r.mnemonic == 'call':
            require(r.operands[0].type == X86_OP_IMM and r.operands[0].imm == 0x58ec190, 'only filter predicate calls')
    require({x for edges in graph.values() for x in edges if x not in graph} == {0x58f890d}, 'sole normal filter exit')
    def path(seq):
        for a,b in zip(seq,seq[1:]):
            require(b in graph[a], f'CFG edge {a:#x}->{b:#x}')
    # Follow full basic blocks between named branch boundaries.
    def walk(start, decisions, end):
        seen = []
        while start != end:
            require(len(seen)<200, 'bounded static path')
            seen.append(start)
            edges = graph[start]
            start = decisions.get(start,edges[0])
            require(start in edges, 'valid chosen edge')
        path(seen+[end])
        return [hex(x) for x in seen+[end]]
    paths = {
        'empty':walk(0x58f87f0,{0x58f884b:0x58f88ae},0x58f890d),
        'one_retained':walk(0x58f87f0,{0x58f88a7:0x58f88a9},0x58f890d),
        'one_removed':walk(0x58f87f0,{0x58f889b:0x58f88b2,0x58f88b9:0x58f890d},0x58f890d),
        'retained_after_hole':walk(0x58f88cc,{},0x58f88c0),
        'removed_after_hole':walk(0x58f88cc,{0x58f88f9:0x58f88c0},0x58f88c0),
    }
    # Normal-return ownership handoff dominates the sole RET. Calls are opaque
    # fallthroughs; no exceptional edge or callee return guarantee is inferred.
    normal = {}
    for va,r in rows.items():
        if r.mnemonic in ('ret','ud2','int3'):
            normal[va] = []
        elif r.mnemonic.startswith('j'):
            require(r.operands[0].type == X86_OP_IMM,'normal graph has no computed jump')
            normal[va] = [r.operands[0].imm]
            if r.mnemonic != 'jmp': normal[va].append(va+r.size)
        else:
            normal[va] = [va+r.size]
    def reachable(start,stop,cut):
        todo=[start]; seen=set()
        while todo:
            va=todo.pop()
            if va == cut or va in seen: continue
            if va == stop: return True
            seen.add(va)
            todo.extend(x for x in normal.get(va,[]) if x in normal)
        return False
    dominators = [0x58f890d,0x58f8c48,0x58f8c6e]
    require(reachable(0x58f87f0,0x58f8c9a,None),'normal RET reachable')
    for cut in dominators:
        require(not reachable(0x58f87f0,0x58f8c9a,cut),'all normal returns cross handoff')
    require([va for va,r in rows.items() if r.mnemonic=='ret']==[0x58f8c9a],'sole RET')
    # Direct call census for the chosen post-place entry. Candidate byte hits
    # must also be instruction starts in a fully decoded containing FDE.
    text = next(s for s in secs if s['name']=='.text')
    blob = data[text['offset']:text['offset']+text['size']]
    xrefs, rejected_candidates = [], []
    for opcode in (0xe8,0xe9):
        p = blob.find(bytes([opcode]))
        while p >= 0:
            if p+5 <= len(blob):
                va = text['address']+p
                target = va+5+struct.unpack_from('<i',blob,p+1)[0]
                if target == 0x58f87f0:
                    f = fs[bisect.bisect_right(starts,va)-1]
                    if va < f['end'] and va in body(f['start']):
                        r = body(f['start'])[va]
                        require(r.mnemonic in ('call','jmp') and r.operands[0].type==X86_OP_IMM and r.operands[0].imm==target,'decoded xref')
                        xrefs.append([hex(va),hex(f['start']),hex(f['end']),r.mnemonic])
                    else:
                        rejected_candidates.append(hex(va))
            p = blob.find(bytes([opcode]),p+1)
    require(sorted(x[0] for x in xrefs)==['0x555e0d9','0x555fd69'], 'post-place direct callers')
    # One byte overlay per independently stated instruction fact. Hashes and
    # retained-window comparisons are intentionally bypassed for these checks.
    controls = []
    for va in FACTS:
        r = next(dec.disasm(get(va,15),va,count=1))
        offset = r.size-1
        original = get(va+offset,1)[0]
        def overlay(at,n):
            out = bytearray(get(at,n))
            if at <= va+offset < at+n:
                out[va+offset-at] = original ^ 1
            return bytes(out)
        try:
            semantic(overlay)
        except AssertionError:
            controls.append(hex(va+offset))
        else:
            raise AssertionError(f'control survived {va:#x}')
    record = {'target_sha256':PIN,'capstone':capstone.__version__,'fdes':fde_records,'relocation_facts':relocation_facts,'normal_return_dominators':[hex(x) for x in dominators],'windows':windows,'filter_cfg':{hex(k):[hex(x) for x in v] for k,v in graph.items()},'boundary_paths':paths,'direct_xrefs':sorted(xrefs),'rejected_raw_xref_candidates':rejected_candidates,'mutation_addresses':controls}
    if '--write' in sys.argv:
        (HERE/'observations.json').write_text(json.dumps(record,indent=2)+'\n')
    else:
        require(record==json.loads((HERE/'observations.json').read_text()),'replay differs from retained observations')
    print(json.dumps({'target_sha256':PIN,'fdes':len(fde_records),'selected_windows':len(windows),'selected_bytes':sum(b-a for a,b in WINDOWS),'decoded_instructions':sum(len(w['rows']) for w in windows),'semantic_facts':len(FACTS),'corruptions_rejected':len(controls),'boundary_CFG_paths':len(paths),'direct_xrefs':sorted(xrefs),'scope':'static filter and handoff proof; no target execution, emulation, implementation identity or full gate'},indent=2))

if __name__=='__main__':
    main()
