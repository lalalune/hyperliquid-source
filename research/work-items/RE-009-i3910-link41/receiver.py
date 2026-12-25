"""Disambiguate borrowed and owned writer specializations after the first comparison."""
from copy import deepcopy
import json

import capstone as cs

from inputs import HERE, SERIAL, canonical, sha
from predict import one, place, require


def receiver(md, raw):
    # Follow the writer argument in rsi along the fall-through path to
    # the first load of Vec.len. Record pointer loads, not plain moves.
    regs = {cs.x86.X86_REG_RSI:0}
    trace = []
    for ins in md.disasm(raw,0):
        if ins.mnemonic == 'call':
            regs = {r:n for r,n in regs.items() if ins.reg_name(r) in
                    ('r12','r13','r14','r15','rbx','rbp')}
            continue
        if ins.mnemonic != 'mov' or ins.operands[0].type != cs.CS_OP_REG:
            continue
        dst, src = ins.operands
        if src.type == cs.CS_OP_REG and src.reg in regs:
            regs[dst.reg] = regs[src.reg]
        elif src.type == cs.CS_OP_MEM and not src.mem.index and src.mem.base in regs:
            depth = regs[src.mem.base]
            if src.mem.disp == 16:
                trace.append([ins.address,ins.op_str])
                return depth,trace
            if src.mem.disp != 0:
                regs.pop(dst.reg,None)
                continue
            regs[dst.reg] = depth+1
        else:
            regs.pop(dst.reg,None)
            continue
        trace.append([ins.address,ins.op_str])
    raise ValueError('no vector length access')


def rust_controls(md):
    sets = json.loads((HERE/'writer.json').read_bytes())
    result = {}
    for label, rows in sets.items():
        info = {}
        for name, row in rows.items():
            if 'write_bin_len' in name:
                continue
            symbol = row['fields'][0][3]
            require('write_bin_len' in symbol, 'compiler writer reference')
            parent = bytes.fromhex(row['raw'])
            child = bytes.fromhex(rows[symbol]['raw'])
            parent_depth, trace = receiver(md,parent)
            child_depth, trace2 = receiver(md,child)
            require(parent_depth == child_depth, 'receiver depth transfer')
            if 'writer5owned' in name:
                require(parent_depth == 0, 'owned writer')
            if 'writer8borrowed' in name:
                require(parent_depth == 1, 'borrowed writer')
            info[name] = dict(method=symbol, extent=len(parent), target_extent=len(child),
                              depth=parent_depth, caller=trace, callee=trace2)
        require({x['depth'] for x in info.values()} == {0,1}, 'both writer classes')
        result[label] = info
    return result


def classify(s, marker, grow, reserve, depth):
    group = {}
    # No presumed function size or address order. The earlier marker
    # filter accepted only the inline short form. Accept both schedules.
    for a in sorted(s.fd):
        b = s.raw(a)
        if not (b'\xc4' in b and b'\xc6' in b and b'\x00\x01\0\0' in b and b'\0\0\x01\0' in b):
            continue
        # Prefilter for a little-endian 256 in the first 95 bytes.
        # Check all four decoded operands across the body.
        prefix = b[:95]
        if b'\x00\x01\0\0' not in prefix:
            continue
        values = {o.imm for i in s.md.disasm(b,0) if i.mnemonic in ('cmp','mov')
                  for o in i.operands if o.type==cs.CS_OP_IMM}
        if not {196,198,256,65536} <= values:
            continue
        calls = s.calls(a)
        if not (calls & set(s.analogs(marker))):
            continue
        pointer, path = receiver(s.md,b)
        group[a] = dict(extent=len(b),depth=pointer,path=path,
                        marker=marker in calls,grow=grow in calls,reserve=reserve in calls,
                        children=list(map(hex,sorted(calls))))
    selected = one((q for q,case in group.items() if case['depth']==depth and case['marker']
                    and case['reserve']), 'borrowed length writer')
    return group,selected


def refine(s, original):
    plan = deepcopy(original)
    source = s.compiled[SERIAL]
    depth, trace = receiver(s.md,bytes.fromhex(source['raw']))
    rust = rust_controls(s.md)
    serial = plan['serial']
    marker,grow,reserve = (int(serial[k],16) for k in ('marker','grow','reserve'))
    options, selected = classify(s,marker,grow,reserve,depth)
    require(depth==1 and options[selected]['grow'], 'borrowed capacity checks')
    row = plan['placements'][hex(SERIAL)]
    prior = {x['offset']:int(x['destination'],16) for x in row['assigned']}
    require(options[prior[45]]['depth']==0, 'first prediction is owned')
    require({k for k in prior}=={45,169,254,317}, 'serializer fields')
    new, assigned = place(source,SERIAL,prior | {45:selected})
    plan['placements'][hex(SERIAL)] = dict(assigned=assigned,sha256=sha(new))
    for alt in options:
        if alt!=selected:
            plan['alternatives'][hex(SERIAL)]['other writer '+hex(alt)]={'45':hex(alt)}
    plan['receiver'] = dict(depth=depth, caller=trace, candidates={hex(q):v for q,v in options.items()},
                            chosen=hex(selected), first_prediction=sha(canonical(original)),
                            controls=rust, writer_sha256=sha((HERE/'writer.json').read_bytes()))
    return plan,new
