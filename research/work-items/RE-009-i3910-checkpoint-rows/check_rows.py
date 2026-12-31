"""RE-009 #3910. Checkpoint accumulator copies and lane arithmetic, static only."""
import argparse
import json
from pathlib import Path
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-009-i3910-checkpoint-rayon')
sys.path.insert(0, str(BASE))
from census import (LANES, SHA, dyn, frames, function, lookup, one, read,
                    require, resume, sha, target, trace, word)

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
WIDTH = 0x810


def memory(i, op):
    return i.reg_name(op.mem.base), i.reg_name(op.mem.index), op.mem.scale, op.mem.disp


def walk(body, base, row, refs=None):
    """Track only stack-address producers and memcpy operands on the nonempty path."""
    native = refs is None

    def endpoint(i, value):
        if native:
            return value
        return refs[i.address+i.size-4][0].split('.llvm.')[0]

    code = list(md.disasm(body, base))
    require(sum(i.size for i in code) == len(body), 'decode')
    starts = {i.address for i in code}
    calls = []
    regs = {}
    copies = []
    stack = 0
    for i in code:
        m, ops = i.mnemonic, i.operands
        if m.startswith('j'):
            require(ops[0].imm in starts, 'branch')
        if m == 'sub' and i.op_str.startswith('rsp,'):
            stack += ops[1].imm
        if m in ('mov','lea') and ops[0].type == X86_OP_REG:
            dest = i.reg_name(ops[0].reg)
            src = ops[1]
            if src.type == X86_OP_IMM:
                value = src.imm
            elif src.type == X86_OP_REG:
                value = regs.get(i.reg_name(src.reg))
            else:
                b, index, _, disp = memory(i, src)
                value = None
                if b == 'rip':
                    value = endpoint(i, i.address+i.size+disp)
                    require(value == (0x64df508 if native else 'memcpy'), 'memcpy load')
                if b == 'rsp' and not index:
                    if m == 'lea':
                        value = disp
                    elif disp == 0 and not row:
                        value = 'item'
            regs[dest] = value
        if m != 'call':
            continue
        a = ops[0]
        if a.type == X86_OP_REG:
            require(regs[i.reg_name(a.reg)] == (0x64df508 if native else 'memcpy'), 'memcpy call')
            require(regs['edx'] == WIDTH, 'copy length')
            copies.append([regs['rdi'], regs['rsi']])
        elif a.type == X86_OP_IMM:
            calls.append([i.address-base, endpoint(i,a.imm)])
        else:
            require(a.type == X86_OP_MEM and memory(i, a)[0] == 'rip', 'GOT')
            calls.append([i.address-base, endpoint(i,i.address+i.size+a.mem.disp)])
        for key in ('rax','rcx','rdx','edx','rdi','rsi','r8','r9','r10','r11'):
            regs.pop(key, None)
    if row:
        tmp, out = (0x2090,0x28a8) if native else (0x1880,0x2098)
        left, right, lanes = 0x50,0x860,0x860
        expected = [[left,0x1070],[right,tmp],[out,left],[0x1070,out]]
        require(stack == out+WIDTH, 'row frame')
    elif native:
        left, right, lanes = 0x18,0x828,0x1848
        expected = [[lanes,'item'],[left,0x2058],[right,'item'],[0x2058,left]]
        require(stack == 0x2868, 'fold frame')
    else:
        left, right, lanes = 0x48,0x858,0x858
        expected = [[left,0x1068],[right,'item'],[0x1068,left]]
        require(stack == 0x1878, 'fold frame')
    require(copies == expected, 'copy graph')
    mid = one(k for k,i in enumerate(code) if i.mnemonic == 'paddw')
    loop = code[mid-10:mid+9]
    require([i.mnemonic for i in loop] ==
            ('movdqu movdqa psrlw psllw por movdqu movdqa psrlw psllw por '
             'paddw movdqa psrlw psllw por movdqu add cmp jne').split(), 'lane ops')
    require(loop[-1].operands[0].imm == loop[0].address and
            [i.op_str for i in loop[-3:-1]] == ['rax, 8','rax, 0x400'], 'loop bounds')
    require([memory(i,o) for i in loop for o in i.operands if o.type == X86_OP_MEM]
            == [('rsp','rax',2,d) for d in (left,lanes,left)], 'lane inputs')
    first = one(k for k,i in enumerate(code) if i.mnemonic == 'xor' and i.op_str == 'eax, eax')
    k = first - (13 if row else 12)
    counters = code[k:first]
    require([i.mnemonic for i in counters] ==
            ('mov add mov '+('mov ' if row else '')+
             'cmovb cmovae mov mov add mov cmovb cmovae mov').split(), 'carry ops')
    require([memory(i,o)[3] for i in counters for o in i.operands if o.type == X86_OP_MEM]
            == [left+2048,right+2048,left+2056,left+2048,right+2056,left+2056], 'counter inputs')
    start = counters[0].address-base
    end = loop[-1].address+loop[-1].size-base
    return dict(instructions=len(code), stack=stack, copies=copies, calls=calls,
                arithmetic=[start,end], lane=loop[0].address-base)


def cleanup(table, body, row):
    """Decode the observed ULEB128 action-free call-site tables."""
    require(table[:3] == bytes.fromhex('ffff01'), 'LSDA encoding')
    end = 4+table[3]
    require(end <= len(table) and not any(table[end:]), 'LSDA padding')
    cursor = 4

    def field():
        nonlocal cursor
        value = 0
        for shift in range(0, 35, 7):
            require(cursor < end, 'short ULEB')
            byte = table[cursor]
            cursor += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError('oversized ULEB')

    ins = list(md.disasm(body,0))
    starts = {i.address for i in ins} | {len(body)}
    regions = []
    while cursor < end:
        start, length, landing, action = [field() for _ in range(4)]
        require(action == 0 and start in starts and start+length in starts
                and landing in starts and 0 < length, 'region')
        regions.append([start,length,landing])
    start,length,landing = one(reg for reg in regions if reg[2])
    protected = [k for k,i in enumerate(i for i in ins if i.mnemonic == 'call')
                 if start <= i.address < start+length]
    require(protected == ([1,2] if row else [0]), 'protected calls')
    landing_ins = one(i for i in ins if i.address == landing)
    require(landing_ins.mnemonic == 'mov' and landing_ins.op_str == 'rbx, rax',
            'landing saves exception')
    return regions


def inspect(folder, group, row):
    _, fold, extend, _, consume, _, encoder = group
    va = consume if row else fold
    symbol, _ = lookup(folder, '12consume_iter17h' if row else '5apply17h', True)
    src, refs, sf, sl = function(folder,symbol)
    tf, dst = target(va)
    require(len(src) == word(sf,12) == len(dst)-(16 if row else 70), 'extent control')
    a, b = walk(src,0,row,refs), walk(dst,va,row)
    labels = (['memcpy','element','expand','memcpy','sdallocx','_Unwind_Resume'] if row
              else ['par_extend','memcpy','memcpy','sdallocx','sdallocx','_Unwind_Resume'])
    require(all(label in name for label, (_, name) in zip(labels, a['calls'], strict=True)), 'symbols')
    endpoints = [encoder,0x36c6100] if row else [extend]
    require([d for _,d in b['calls']] ==
            ([0x64df508,*endpoints,0x64df508,0x64df4a0,resume] if row else
             [*endpoints,0x64df508,0x64df508,0x64df4a0,0x64df4a0,resume]), 'destinations')
    require(dyn[0x64df508] == ('glob','memcpy') and
            dyn[0x64df4a0] == ('relative',0x635de30) and resume == 0x63f0a50, 'binding')
    # The extra GOT load is the register used for all loop copies.
    order = labels.copy()
    order.insert(1 if row else 2,'memcpy')
    relocations = []
    for (off,(name,kind,add)), label in zip(sorted(refs.items()),order,strict=True):
        require(label in name and add == -4 and src[off:off+4] == bytes(4)
                and kind == (9 if label in ('memcpy','sdallocx') else 4), 'RELA')
        relocations.append([off,name.split('.llvm.')[0],kind,add])
    lo, hi = a['arithmetic']
    l, h = b['arithmetic']
    # Change the first copy length in the compiler output, preserving its encoding.
    block = next(i for i in md.disasm(src,0) if i.mnemonic == 'mov' and i.op_str == 'edx, 0x810'
                 and i.address > a['calls'][1][0])
    damaged = bytearray(src)
    damaged[block.address+block.imm_offset] ^= 1
    try:
        walk(damaged,0,row,refs)
    except ValueError as error:
        require(str(error) == 'copy length', 'wrong failure')
    else:
        raise ValueError('accepted copy mutation')
    if row:
        require(src[lo:hi] == dst[l:h] and l-lo == 16, 'arithmetic bytes')
        for n in range(lo,hi):
            damaged = bytearray(src[lo:hi])
            damaged[n-lo] ^= 1
            require(damaged != dst[l:h], 'flip')
        require(src[lo:hi] != dst[l+1:h+1] and src[lo:hi-1] != dst[l:h], 'bounds')
    else:
        require(src[lo:hi] != dst[l:h], 'fold mismatch')
    lsda = frames[va]+17+word(tf,17)
    tl = read(lsda,24 if row else 16)
    require(len(tl)==len(sl) and tl!=sl and sf[16]==tf[16]==4, 'exception differences')
    sc, tc = cleanup(sl,src,row), cleanup(tl,dst,row)
    if row:
        require(sc == [[0,sc[1][0],0], [sc[1][0],35,len(src)-41],
                       [sc[1][0]+35,len(src)-sc[1][0]-35,0]], 'consumer LSDA')
        require(tc == [[0,sc[0][1]+16,0], [sc[1][0]+16,35,sc[1][2]+16],
                       [sc[2][0]+16,sc[2][1],0]], 'consumer shift')
    print(hex(va), len(src), 'vs', len(dst), 'copies',len(a['copies']),len(b['copies']),
          'arithmetic',hex(va+l),hex(va+h), 'equal',src[lo:hi]==dst[l:h])
    return dict(start=va,end=va+len(dst),object=symbol,source=src.hex(),target_sha256=sha(dst),
                source_sha256=sha(src),relocations=relocations,source_trace=a,target_trace=b,
                fde=frames[va],source_fde=sf.hex(),target_fde=tf.hex(),lsda=lsda,
                source_regions=sc,target_regions=tc,source_lsda=sl.hex(),target_lsda=tl.hex())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('build',type=Path)
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    print('RE-009 #3910 node #115 Linux x86-64',SHA)
    doc = dict(target=SHA,inputs={},lanes={})
    for f in [HERE/'batch.rs',BASE/'record.rs',args.build/'allocator.rs']:
        require(f.read_bytes()==(args.build/f.name).read_bytes(), 'build source')
        doc['inputs'][f.name]=sha(f.read_bytes())
    for lane,group in LANES.items():
        sub=args.build/(lane+'16')
        doc['lanes'][lane]=dict(edges=trace(group),consumer=inspect(sub,group,True),
                                fold=inspect(sub,group,False))
    out=HERE/'rows.json'
    content=json.dumps(doc,indent=2, sort_keys=True)+'\n'
    if args.write:
        out.write_text(content)
    require(content==out.read_text(),'replay')
    print('Six extent mismatches, no registration.',sha(out.read_bytes()))


if __name__ == '__main__':
    main()
