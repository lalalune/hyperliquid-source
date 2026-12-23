#!/usr/bin/env python3
"""MIT. Compare complete Rayon joins, their recursive call targets and exceptional edges."""
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from collections import Counter

sys.dont_write_bytecode = True
if not __debug__:
    raise RuntimeError('run without -O')
import capstone as cs
from capstone.x86 import X86_OP_IMM
from build import ROOT, HERE, WORK, SRC, DEQUE, TAIL, build, sha

sys.path.insert(0, str(TAIL.parent))
from replay import Elf
sys.path.insert(0, str(ROOT / 'tools'))
import foundation_lsda_call_site as eh
from byte_progress import compare

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = '73eb63e2fdfedda0ee6f19f0279163ceaad502af'
SIZE = 1618
COUNTS = [0,1,2,3,4,5,15,16,17,63,64,65,1025]
# join -> (build, worker callback, recursive bridge, result, list and job destructors)
CASES = {
    0x2955920: ('prune', 0x2a15850, 0x29fbe00, 0x29e66a0, 0x2e4bd10, 0x29f2090),
    0x2951590: ('prune', 0x2a18220, 0x29fa380, 0x29e66a0, 0x2e4bd10, 0x29f2090),
    0x2951bf0: ('marks', 0x2a153d0, 0x29f9d30, 0x29ea530, 0x2e4bc60, 0x29e0d90),
}
GOT = {
    'resume_unwinding': (0x64e6ca0, 0x5bbebc0), '_rjem_sdallocx': (0x64df4a0, 0x635de30),
    'wake_any_threads': (0x64e6ca8, 0x5bc0d90), 'panicking5panic': (0x64df730, 0x1680e60),
    'wait_until_cold': (0x64e6cb0, 0x5bbbb60), 'unwrap_failed': (0x64df830, 0x1680c10),
    'panic_const_sub_overflow': (0x64df848, 0x1681e40), 'panic_const_mul_overflow': (0x64df870, 0x1681dc0),
    'rust_panic_cleanup': (0x64dfe88, 0x5bb19f0), 'GLOBAL_PANIC_COUNT': (0x64dfe90, 0x6500090),
    'join_recover_from_panic': (0x64e6cb8, 0x5bc0aa0), 'panic_in_cleanup': (0x64df4c0, 0x1680cab),
}
LOC = {
    ('job.rs', 230, 32): 0x6440e38, ('job.rs', 102, 32): 0x6440e50,
    ('deque.rs', 64, 33): 0x6450c20, ('sleep/counters.rs', 258, 9): 0x6440e68,
    ('deque.rs', 407, 29): 0x6450c38, ('iter/plumbing/mod.rs', 427, 25): 0x64440b0,
}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
unpack = struct.unpack_from


def read(e, va, n):
    s, = [s for s in e.sections if s[3] and s[3] <= va and va+n <= s[3]+s[5] and s[1] != 8]
    i = s[4]+va-s[3]
    return e.data[i:i+n]


def pointers(e):
    return {off: a for off, info, a in e.rela(e.index('.rela.dyn')) if info == 8}


def frame(e, va):
    h = e.index('.eh_frame_hdr')
    base, head = e.sections[h][3], e.blob(h)
    assert head[:4].hex() == '011b033b' and len(head) == 12+8*unpack('<I', head, 8)[0]
    pos, = [base+y for x,y in struct.iter_unpack('<ii', head[12:]) if base+x == va]
    def record(p):
        return read(e, p, 4+unpack('<I', read(e,p,4))[0])
    raw = record(pos)
    cie = pos+4-unpack('<I',raw,4)[0]
    desc = eh.parse_cie(record(cie), 8, cie)
    fde, body = eh.parse_fde(raw, 8, desc, pos)
    assert fde['entry'] == va and not fde['initial_location_indirect']
    return dict(fde=pos, cie=cie, length=fde['range'], lsda=(fde['lsda'] or {}).get('value'),
                cfi=raw[body:].hex(), raw=raw.hex())


def decode(code):
    items = {i.address:i for i in MD.disasm(code, 0)}
    assert sum(i.size for i in items.values()) == len(code)
    for i in items.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == X86_OP_IMM and i.operands[0].imm in items
    return items


def rel32(b, pc, off):
    return pc+off+4+unpack('<i', b, off)[0]


def resume_slot(e, va):
    # The call goes through a PLT stub in both ELF files.
    stub = read(e,va,6)
    assert stub[:2] == b'\xff\x25'
    slot = rel32(stub,va,2)
    dyn = e.symbols(e.index('.dynsym'))
    info, = [i for off,i,a in e.rela(e.index('.rela.plt')) if off==slot and a==0]
    assert info & 0xffffffff == 7 and dyn[info>>32][0]=='_Unwind_Resume'
    return slot


def extract(directory):
    hits = []
    helpers = {}
    for path in sorted(directory.glob('*.rcgu.o')):
        e = Elf(path.read_bytes())
        syms = e.symbols(e.index('.symtab'))
        for name, info, sec, value, size in syms:
            if info & 15 == 2 and '24bridge_producer_consumer6helper17h' in name and size:
                assert value==0 and len(e.blob(sec))==size and name not in helpers
                reloc = e.rela(e.index('.rela'+e.names[sec]))
                helpers[name] = (e.blob(sec), [(o,info & 0xffffffff,add) for o,info,add in reloc])
            if info & 15 != 2 or not name.startswith('_ZN10rayon_core4join12join_context28_') or not size:
                continue
            assert size == SIZE and value == 0 and e.names[sec] == '.text.'+name
            body = e.blob(sec)
            assert len(body) == SIZE
            def rels(section):
                for off,k,a in e.rela(e.index('.rela'+section)):
                    sym,_,idx,_,_ = syms[k >> 32]
                    yield dict(offset=off,kind=k & 0xffffffff,addend=a,symbol=sym or e.names[idx])
            refs = sorted(rels(e.names[sec]),key=lambda r:r['offset'])
            ehrel = {r['offset']:r for r in rels('.eh_frame')}
            p, = [i for i,r in ehrel.items() if r['symbol']==e.names[sec]]
            table = '.gcc_except_table.'+name
            assert ehrel[p+9]['symbol']==table and '.rela'+table not in e.names
            assert all(ehrel[j]['kind']==2 and ehrel[j]['addend']==0 for j in (p,p+9))
            data = e.blob(e.index('.eh_frame'))
            assert unpack('<IB',data,p+4) == (SIZE,4)
            cfi = data[p+13:p-4+unpack('<I',data,p-8)[0]]
            hits.append((body, refs, e.blob(e.index(table)), cfi, name))
    (body,refs,lsda,cfi,name), = hits
    binary = Elf((directory/'recon').read_bytes())
    symbols = {n:(v,l) for n,i,s,v,l in binary.symbols(binary.index('.symtab')) if i&15 == 2 and l}
    pc,n = symbols[name]
    assert n == SIZE
    linked = read(binary,pc,n)
    assert compare(body,linked,refs)['relocation_qualified']
    bridge_name, = {r['symbol'].removeprefix('.text.') for r in refs if '6helper17h' in r['symbol']}
    helper, reloc = helpers[bridge_name]
    helper_pc, size = symbols[bridge_name]
    linked_helper = read(binary,helper_pc,size)
    assert size == len(helper)
    return body, refs, lsda, cfi, name, pc, linked, binary, symbols, (helper,reloc,linked_helper)


def place(va, raw, refs, linked, pc, binary, symbols, target):
    _,job,bridge,result,listing,pending = CASES[va]
    direct = {'6resize':0x2d0ecc0,'3pop':0x2d0eb60,'5steal':0x2d0eef0,
              '6helper':bridge,'SpinLatch':pending,'JobResult':result,'LinkedList':listing,
              '_Unwind_Resume':0x63f0a50}
    slots, local = pointers(target), pointers(binary)
    symtab = binary.symbols(binary.index('.symtab'))
    symbol_addrs = {(n,v) for n,_,_,v,_ in symtab}
    phoff, = unpack('<Q',binary.data,32)
    step,count = unpack('<HH',binary.data,54)
    tls, = [p for p in range(phoff,phoff+count*step,step) if unpack('<I',binary.data,p)[0]==7]
    memsz,align = unpack('<QQ',binary.data,tls+40)
    assert memsz % align == 0
    out = bytearray(raw)
    ins = decode(raw)
    mapped = []
    for ref in refs:
        off,k,a,sym = (ref[x] for x in ('offset','kind','addend','symbol'))
        assert raw[off:off+4] == bytes(4)
        i, = [i for i in ins.values() if i.address <= off < i.address+i.size]
        assert (i.address+i.disp_offset == off and i.disp_size==4 or
                i.address+i.imm_offset == off and i.imm_size==4)
        r = dict(ref)
        if k==23:
            assert 'LOCAL_PANIC_COUNT' in sym and a in (0,8)
            base, = [v for n,t,s,v,l in symtab if n==sym and t&15==6 and l==16]
            assert unpack('<i',linked,off)[0]==base+a-memsz
            r['linked_tp_offset'] = base+a-memsz
            value = -1120+a
            r['tp_offset'] = value
        else:
            assert a == -4
            actual = rel32(linked,pc,off)
            r['linked_va'] = actual
            if k==9:
                key, = [key for key in GOT if key in sym]
                dest, add = GOT[key]
                assert slots[dest] == add
                assert (sym,local[actual]) in symbol_addrs
                r.update(relative=add,linked_relative=local[actual],role=key)
            elif k==4 or '7execute' in sym:
                if k==2:
                    assert '7execute' in sym
                    key, dest = 'execute',job
                else:
                    key = next(k for k in direct if k in sym)
                    dest = direct[key]
                r['role'] = key
                if key=='_Unwind_Resume':
                    r.update(plt_slot=resume_slot(target,dest),linked_plt_slot=resume_slot(binary,actual))
                else:
                    addr, length = symbols[sym.removeprefix('.text.')]
                    assert actual == addr, (key,hex(actual),hex(addr))
                    r['linked_length'] = length
            else:
                assert k==2 and 'anon.' in sym
                if actual in local:
                    length,line,col = unpack('<QII',read(binary,actual+8,16))
                    suffix = read(binary,local[actual],length).decode().rsplit('/src/',1)[1]
                    dest = LOC[suffix,line,col]
                    n,l,c = unpack('<QII',read(target,dest+8,16))
                    assert (l,c)==(line,col) and read(target,slots[dest],n).endswith(('/src/'+suffix).encode())
                    r.update(role=suffix,line=l,column=c,source_path_length=length,target_path_length=n)
                else:
                    dest = 0x60166f
                    assert read(binary,actual,40)==read(target,dest,40)==b'internal error: entered unreachable code'
                    r.update(role='unreachable')
            r['destination'] = dest
            value = dest+a-(va+off)
        struct.pack_into('<i',out,off,value)
        mapped.append(r)
    assert Counter(r['kind'] for r in refs)=={2:8,4:9,9:18,23:2}
    assert Counter(r['role'] for r in mapped if r['kind']==4)==Counter([*direct,'6helper'])
    assert {r['tp_offset'] for r in mapped if r['kind']==23}=={-1120,-1112}
    assert {r['role'] for r in mapped if r['kind']==9}==set(GOT)
    return bytes(out), mapped


def target_offset(x):
    # Separate correspondence for CFG checks only. No edits to either body.
    return x+4 if 0x562 <= x < 0x610 else x


def graph(va, placed, original, refs, source_table, target_table):
    left, right = decode(placed), decode(original)
    assert len(left)==358 and len(right)==360 and len(placed)==len(original)==SIZE
    assert set(map(target_offset,left)) == set(right)-{0x562,0x564}
    # The last instruction before the extra pads is unconditional in both bodies.
    assert left[0x560].mnemonic==right[0x560].mnemonic=='jmp'
    for x in (0x562,0x564):
        pad = right[x]
        assert pad.mnemonic=='jmp' and pad.size==2 and pad.operands[0].imm==0x5b4
    fields = {r['offset']:r for r in refs}
    branches = []
    trace = []
    field_count = 0
    for x,i in left.items():
        y = target_offset(x)
        j = right[y]
        assert i.mnemonic == j.mnemonic, (x,y)
        trace.append([x,y,i.bytes.hex(),j.bytes.hex(),i.mnemonic])
        if x==0x602:
            assert i.mnemonic=='nop' and x+i.size == y+j.size == 0x610
            continue
        if x+i.size==0x562:
            assert x==0x560 and i.size==j.size==2
        else:
            assert i.size == j.size and target_offset(x+i.size)==y+j.size
        if i.group(cs.CS_GRP_JUMP):
            a,b = i.operands[0].imm,j.operands[0].imm
            assert target_offset(a)==b
            assert i.imm_offset==j.imm_offset and i.bytes[:i.imm_offset]==j.bytes[:j.imm_offset]
            branches.append([x,a,y,b])
            continue
        rel = [k for k in fields if x<=k<x+i.size]
        if not rel:
            assert i.bytes == j.bytes, (hex(x),hex(y),i.op_str,j.op_str)
            continue
        off, = rel
        field_count += 1
        r = fields[off]
        d = off-x
        assert i.bytes[:d]==j.bytes[:d] and i.bytes[d+4:]==j.bytes[d+4:]
        if r['kind']==23:
            assert unpack('<i',j.bytes,d)[0]==unpack('<i',i.bytes,d)[0]==r['tp_offset']
        else:
            assert rel32(original,va,y+d)==rel32(placed,va,off)==r['destination'], (hex(off),r)
    assert field_count==37
    def rows(data):
        assert len(data)==132
        parsed = eh.decode_lsda(data,0,0)
        assert parsed['header']['header_bytes_hex']=='ff9b7d0171'
        assert data[118:122]==bytes([127,0,1,0]) and data[122:]==bytes(10)
        return [(r['start_offset'],r['start_offset']+r['byte_length'],int(r['landing_pad'],16),
                 r['action']) for r in parsed['call_sites']]
    sr,tr = rows(source_table),rows(target_table)
    assert len(sr)==len(tr)==19
    for (a,b,c,d),(u,v,w,z) in zip(sr,tr):
        assert (target_offset(a),target_offset(b),d)==(u,v,z)
        # Only the overflow and recursive call have additional target pads.
        expected = {0x37d:0x564,0x51c:0x562}.get(a,target_offset(c))
        assert w==expected and (w==0 or w in right)
        assert target_offset(c)==(right[w].operands[0].imm if w in (0x562,0x564) else w)
    calls = []
    def site(pc, items):
        hits = [n for n,(s,e,_,_) in enumerate(items) if s<=pc<e]
        return hits[0] if hits else None
    for x,i in left.items():
        if i.mnemonic=='call':
            y=target_offset(x)
            n=site(x,sr)
            assert n==site(y,tr)
            calls.append([x,y,n])
    assert len(calls)==30 and sum(n is None for x,y,n in calls)==3
    assert all(x in left and (y in left or y==SIZE) and (not z or z in left)
               for x,y,z,_ in sr)
    assert all(x in right and (y in right or y==SIZE) and (not z or z in right)
               for x,y,z,_ in tr)
    return dict(branches=branches, calls=calls, source_rows=sr, target_rows=tr,
                instructions=trace, target_only_jumps=[[x,right[x].bytes.hex()] for x in (0x562,0x564)])


def context(e,va):
    typ,job,bridge,*_ = CASES[va]
    result = {}
    for start,callee in [(job,bridge),(bridge,va)]:
        f = frame(e,start)
        data = read(e,start,f['length'])
        instructions = decode(data)
        sites = [start+x for x,i in instructions.items() if i.mnemonic=='call'
                 and i.operands[0].type==X86_OP_IMM and start+i.operands[0].imm==callee]
        assert len(sites)==1
        result[hex(start)] = dict(sha256=sha(data),length=len(data),fde=f['fde'],
                                  site=sites[0],bytes=read(e,sites[0],5).hex(),callee=callee)
    if typ=='prune':
        assert f['length']==1079
        checks = {
            0x41: 'shl r13, 4',0x77:'mov dword ptr [rax + rcx*4 + 0x10], edx',
            0x83:'movups xmmword ptr [rax + rcx*4], xmm0',0x94:'add r14, 0x10',
            0x9d:'mov rdx, qword ptr [r14 + 8]',0xa1:'mov rsi, qword ptr [rdx + 0x38]',
            0xa5:'or rsi, qword ptr [rdx + 0x50]',0xa9:'jne 0x94',
            0xab:'mov rdx, qword ptr [r14]',0xae:'mov esi, dword ptr [rdx + 0x10]',
            0xb8:'movups xmm0, xmmword ptr [rdx]'}
        for x,want in checks.items():
            i = instructions[x]
            assert i.mnemonic+' '+i.op_str==want, (i.mnemonic,i.op_str,want)
        result['filter'] = [[x,instructions[x].bytes.hex(),s] for x,s in checks.items()]
    return result


def linked_context(e, binary, pc, fields, va, result, helper, before):
    """Check both directions of recursion independently of the placement table."""
    _,job,bridge,*_ = CASES[va]
    callback, = [r for r in fields if r.get('role')=='execute']
    one,two = [r for r in fields if r.get('role')=='6helper']
    assert one['symbol']==two['symbol'] and one['linked_va']==two['linked_va']
    for addr,src,callee in [(job,callback,one['linked_va']),(bridge,one,pc)]:
        entry,size = src['linked_va'],src['linked_length']
        data = read(binary,entry,size)
        items = decode(data)
        site, = [x for x,i in items.items() if i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM
                 and entry+i.operands[0].imm==callee]
        result[hex(addr)]['linked'] = dict(start=entry,length=size,sha256=sha(data),
                                            offset=site,call=items[site].bytes.hex(),callee=callee)
    if 'filter' not in result:
        return result
    # Compare the complete six-instruction selection sequence in the
    # original and revised Rust. Refuse fields in either source sequence.
    checks = {
        0x43:'shl r12, 4',0x74:'mov dword ptr [rax + rcx*4 + 0x10], edx',
        0x7d:'movups xmmword ptr [rax + rcx*4], xmm0',0x8e:'add r14, 0x10',
        0x97:'mov rdx, qword ptr [r14 + 8]',0x9b:'mov rsi, qword ptr [rdx + 0x38]',
        0x9f:'or rsi, qword ptr [rdx + 0x50]',0xa3:'jne 0x8e',
        0xa5:'mov rdx, qword ptr [r14]',0xa8:'mov esi, dword ptr [rdx + 0x10]',
        0xaf:'movups xmm0, xmmword ptr [rdx]'}
    for x,want in checks.items():
        assert items[x].mnemonic+' '+items[x].op_str==want
    result['linked_filter'] = [[x,items[x].bytes.hex(),s] for x,s in checks.items()]
    target = read(e,bridge+0x9d,20)
    def predicate(product, start):
        body,relocs,linked = product
        assert len(body)==len(linked)==839
        assert not any(o<start+20 and o+4>start for o,k,a in relocs)
        snippet = body[start:start+20]
        assert snippet==linked[start:start+20]
        ins = decode(body)
        assert start in ins and start+20 in ins and ins[start+12].operands[0].imm==start-9
        assert ins[start-9].mnemonic=='add' and ins[start-9].op_str=='r14, 0x10'
        return dict(offset=start, hex=snippet.hex(), full_sha256=sha(body),
                    linked_sha256=sha(linked), diffs=compare(snippet,target,[])['raw_difference_offsets'])
    old = predicate(before,0x92)
    new = predicate(helper,0x97)
    assert old['diffs']==[7,11] and new['diffs']==[]
    result['selection'] = dict(start=bridge+0x9d, end=bridge+0xb1,
                               target_hex=target.hex(), before=old, after=new)
    for k in range(20):
        assert compare(flip(target,k),bytes.fromhex(new['hex']),[])['raw_difference_offsets']==[k]
    print(hex(bridge+0x9d),'predicate 18 -> 20 / 20 raw, 20 flips rejected, 16 static input pairs')
    prior = decode(before[0])
    def selected(ins, base, row):
        lhs,rhs,branch = (ins[base+i] for i in (0,4,8))
        assert (lhs.mnemonic,rhs.mnemonic,branch.mnemonic)==('mov','or','jne')
        assert lhs.operands[1].size==rhs.operands[1].size==8
        assert lhs.operands[0].reg==rhs.operands[0].reg
        assert lhs.operands[1].mem.base==rhs.operands[1].mem.base
        return row[lhs.operands[1].mem.disp//8] | row[rhs.operands[1].mem.disp//8] == 0
    node = decode(read(e,bridge,1079))
    cases = []
    for b in (0,1,1<<63,2**64-1):
        for u in (0,1,1<<63,2**64-1):
            row = [2**64-1]*11
            row[7],row[10] = b,u
            keep = selected(node,0xa1,row)
            assert keep==selected(items,0x9b,row)==selected(prior,0x96,row)==(b==u==0)
            cases.append([b,u,keep])
    # Recompute which fixture indices survive from the decoded displacements.
    # Non-participating words are nonzero, including every adjacent word.
    for count in COUNTS:
        retained = []
        for idx in range(count):
            row = [2**64-1]*11
            row[7] = (1<<63) if idx%3==1 else 0
            row[10] = 1 if idx%3==2 else 0
            if selected(node,0xa1,row):
                retained.append(idx)
        assert retained==list(range(0,count,3))
    result['read_order_cases'] = cases
    return result


def flip(data, offset):
    return data[:offset]+bytes([data[offset]^1])+data[offset+1:]


def reject(fn):
    try:
        fn()
    except (AssertionError, ValueError):
        return
    raise AssertionError('corruption accepted')


def inspect(e, va, product, source_offset, before):
    raw,refs,table,cfi,name,pc,linked,binary,symbols,helper = product
    f = frame(e,va)
    assert f['length']==SIZE and f['cfi']==cfi.hex()
    t = read(e,va,SIZE)
    gx = read(e,f['lsda'],132)
    placed, fields = place(va,raw,refs,linked,pc,binary,symbols,e)
    results = compare(raw,t,refs)
    assert not results['relocation_qualified'] and results['equal_non_relocation_bytes']==1345
    exact = compare(placed,t,[])
    checks = graph(va,placed,t,fields,table,gx)
    assert len(checks['branches'])==56
    def verify_edges(b=placed, target=t, left=table, right=gx):
        return graph(va,b,target,fields,left,right)
    # Route the right call to the other worker specialization. Its opcode
    # survives a relocation mask, but the role-aware comparison must fail.
    other = next(c[2] for c in CASES.values() if c[2]!=CASES[va][2])
    shifted = bytearray(placed)
    struct.pack_into('<i',shifted,0x393,other-(va+0x397))
    reject(lambda: verify_edges(b=bytes(shifted)))
    # A masked comparison would miss changes in any one of these fields.
    for r in fields:
        reject(lambda: verify_edges(b=flip(placed,r['offset'])))
    for off in (0x1b8,0x392,0x404,0x408,0x563,0x565,0x5b1,0x646,0x64a):
        reject(lambda: verify_edges(target=flip(t,off)))
    for off in (8,46,118,120):
        reject(lambda: verify_edges(right=flip(gx,off)))
    reject(lambda: verify_edges(target=t[:-1]))
    reject(lambda: verify_edges(target=t[1:]+t[:1]))
    reject(lambda: compare(raw[:-1],t,refs))
    reject(lambda: compare(raw,t,refs+[refs[0]]))
    assert results['non_relocation_difference_offsets'] != compare(raw,t,refs[1:])['non_relocation_difference_offsets']
    print(hex(va), 'raw',results['raw_equal_bytes'],'/ 1618, fixed 1345 / 1470, placed',
          exact['raw_equal_bytes'],'/ 1618, CFG 56 branches, 30 calls, 19 LSDA rows, 37 fields')
    return dict(start=va, end=va+SIZE, source_offset=source_offset, source_body_sha256=sha(raw),
                target_body_sha256=sha(t), symbol=name, relocations=fields, frame=f, object_cfi=cfi.hex(),
                linked_va=pc, linked_hex=linked.hex(), linked_sha256=sha(linked),
                object_lsda=table.hex(), target_lsda=gx.hex(), placed_hex=placed.hex(),
                placed_sha256=sha(placed), placed_differences=exact['raw_difference_offsets'],
                placed_equal=exact['raw_equal_bytes'], correspondence=checks, context=linked_context(e,binary,pc,fields,va,context(e,va),helper,before),
                **results)


def stable(value):
    if isinstance(value, dict):
        return {k: stable(v) for k, v in value.items() if not (k.startswith('linked') or k == 'symbol')}
    if isinstance(value, list):
        return [stable(v) for v in value]
    return value


def inputs():
    files = [HERE/'prune.rs', SRC/'Cargo.toml', SRC/'Cargo.lock', TAIL/'src/main.rs',
             TAIL/'px/src/lib.rs', TAIL/'px/Cargo.toml', DEQUE/'src/deque.rs',
             ROOT/'src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0/src/iter/plumbing/mod.rs',
             ROOT/'src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0/src/vec.rs',
             ROOT/'tools/foundation_lsda_call_site.py', TAIL.parent/'replay.py']
    files.extend(ROOT/'src/net-utils/vendor/rayon-core-1.12.1/src'/name for name in
                 ('job.rs','join/mod.rs','registry.rs','sleep/counters.rs'))
    return {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in files}


def candidates(records):
    packet = str(HERE.relative_to(ROOT))
    windows = []
    for n,row in enumerate(records):
        va = row['start']
        marks = CASES[va][0]=='marks'
        role = '24-byte mark' if marks else '20-byte user-state key'
        windows.append(dict(id=f'node115-i3916-step2-a-join-{va:x}',target='node115',
            component='risk' if marks else 'orderbook',dependency='vendored-crates',
            label=f'Rayon join_context, {role} collection, two distinct unwind pads missing, unmatched same-extent candidate ({va:#x})',
            start=va,end=row['end'],target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 post-ThinLTO object, owned Vec filter_map, unplaced',
            boundary_basis='Complete node #115 FDE and compiler STT_FUNC with matching FDE range and CFI',
            source=dict(path=packet+'/bodies.bin',encoding='binary',offset=row['source_offset'],
                        length=SIZE,body_sha256=row['source_body_sha256']),
            evidence=packet+'/records.json',
            relocations=dict(path=packet+'/records.json',pointer=['records',n,'relocations'])))
    return dict(schema_version=1,windows=windows)


def verify(top, write=False):
    e = Elf((ROOT/'artifacts/node/115/hl-node').read_bytes())
    assert sha(e.data)==SHA
    print(HERE.name, 'Linux x86-64 #115',SHA,'base',BASE)
    products = {}
    for key in ['before','prune','marks']:
        first,second = [extract(top/letter/key) for letter in 'AB']
        assert first[:7]==second[:7] and first[9]==second[9]
        products[key] = first
        for letter in 'AB':
            stdout = (top/letter/key/'cases.log').read_text()
            expected = ''.join(f'pairs {n} retained {(n+2)//3}\n' for n in COUNTS) if key!='marks' else ''
            assert expected==stdout
        print('two builds agree',key,sha(first[0]),'linked',sha(first[6]))
    print((top/'A/prune/cases.log').read_text(),end='')
    # The two 20-byte users share a compiler function with separate placements.
    prune = products['prune'][0]
    assert products['before'][0]==prune
    marks = products['marks'][0]
    diff = [i for i,(x,y) in enumerate(zip(prune,marks)) if x!=y]
    assert diff == [0x404,0x408,0x646,0x64a]
    records = [inspect(e,va,products[config[0]],0 if config[0]=='prune' else SIZE,products['before'][9])
               for va,config in CASES.items()]
    for va,record in zip(CASES,records):
        wrong = marks if record['source_offset']==0 else prune
        unmasked = compare(wrong,read(e,va,SIZE),record['relocations'])['non_relocation_difference_offsets']
        assert sorted(set(unmasked)-set(record['non_relocation_difference_offsets']))==diff
    print('each target rejected 37 field edits, 9 instruction edits, 4 LSDA edits,',
          '5 bounds/relocation controls, wrong bridge and other result stride')
    print('20/24-byte specialization differences', [hex(i) for i in diff])
    report = dict(task=HERE.name,issue=3916,base=BASE,target_sha256=SHA,
                  inputs=inputs(),result_stride_differences=diff,records=records)
    for path,data in [('bodies.bin',prune+marks),('records.json',report),('candidates.json',candidates(records))]:
        if isinstance(data,dict):
            data = (json.dumps(data,sort_keys=True,indent=2 if path=='candidates.json' else None)+'\n').encode()
        if write:
            (HERE/path).write_bytes(data)
        if path == 'records.json':
            # Linked addresses and hashed symbol names depend on the checkout path
            # (Cargo path-dependency metadata), so only the rest must reproduce.
            assert stable(json.loads((HERE/path).read_bytes()))==stable(json.loads(data)), path
        else:
            assert (HERE/path).read_bytes()==data, path
        print(path,sha(data))


if __name__=='__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--pair', help='reuse a pair directory generated by build.py under assigned scratch')
    parser.add_argument('--write', action='store_true', help='regenerate the three packet records')
    args = parser.parse_args()
    assert Path.cwd()==ROOT
    for cmd in (['rustc','+1.95.0','-vV'],['cargo','+1.95.0','-V'],['cc','--version']):
        print(subprocess.check_output(cmd,text=True).strip().splitlines()[0])
    print('Python',sys.version.split()[0],'Capstone',cs.__version__)
    WORK.mkdir(parents=True,exist_ok=True)
    if args.pair:
        top = Path(args.pair).resolve()
        assert top.parent==WORK and top.name.startswith('pair-')
        verify(top,args.write)
    else:
        with tempfile.TemporaryDirectory(dir=WORK) as tmp:
            for letter in 'AB':
                build(Path(tmp)/letter)
            verify(Path(tmp),args.write)
