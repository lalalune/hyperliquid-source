"""RE-010 #3925. Compare the complete share-split FDE and its two search paths."""
import collections
import difflib
import io
import json
from pathlib import Path
import re
import runpy
import struct
import sys
from types import SimpleNamespace

import capstone
from elftools.elf.elffile import ELFFile

ITEMS = Path('research/work-items')
base = SimpleNamespace(**runpy.run_path(str(ITEMS / 'RE-010-i3925-vaults-deposit-core/check.py')))
require, reject = base.require, base.reject
START, END = 0x44af2f0, 0x44b04b6
SLOTS = {**base.GOT, 0x64df9f0: (0x5c87d50, '4Once4call')}
DIRECT = {k: base.ROLES[k] for k in (0x44a9430, 0x45578e0, 0x44e0810, 0x44ad9e0, 0x4472ea0)}
LITERALS = {**dict.fromkeys([0x450e80, 0x452030, 0x452040, 0x454dc0, 0x455810, 0x456790], 16),
            **dict.fromkeys([0x458e50, 0x458fa0, 0x459010, 0x459360, 0x459808, 0x4599a0,
                             0x459ba0], 8), 0x7db94c: 43}
DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
DIS.detail = True


def caller(im):
    site = 0x2c41138
    target = site + 6 + int.from_bytes(im.read(site+2, 4), 'little', signed=True)
    require(im.read(site, 2) == b'\xff\x15' and target == 0x64e7bd8 and
            im.dynamic[target] == hex(START), 'withdrawal link')
    return [site, target, START]


def inspect(im, a):
    data = base.body(im, a)
    seq, fields, calls, loads = [], [], [], {}
    if not im.node:
        text, syms = base.relocs(ELFFile(io.BytesIO(im.data)), 'text')
        require(im.symbols[a][1] == len(data), 'symbol span')
    decoded = list(DIS.disasm(data, a))
    require(sum(i.size for i in decoded) == len(data), 'incomplete decode')
    for i in decoded:
        op = i.mnemonic
        operand = i.op_str
        direct = op == 'call' and i.bytes[0] == 0xe8
        if direct or 'rip' in operand:
            pc = i.address + i.size - 4
            require(direct or i.disp_offset == i.size - 4, 'RIP field')
            dst = base.destination(data, a, pc-a)
            slot = (not direct and (op == 'call' or im.dynamic.get(dst) == 'memcmp'))
            f = dict(offset=pc-a, width=4, site=i.address, va=dst)
            if not im.node:
                kind, add, idx = text[pc]
                symbol = syms.get_symbol(idx)
                f.update(type=kind, addend=add, symbol=symbol.name)
                if slot:
                    require((kind, add) == (9, -4), 'GOTPCREL')
                    require(im.dynamic[dst] == ('memcmp' if symbol.name == 'memcmp'
                                                else hex(symbol['st_value'])), 'GOT binding')
                else:
                    base.pc_rela(text, syms, pc, dst-pc-4, 4 if direct else 2)
            if direct:
                if im.node:
                    f['role'] = DIRECT[dst]
                else:
                    f['callee'] = im.symbols[dst][0]
                    f['role'], = [s for s in [*DIRECT.values(), '7get_mut']
                                  if f['callee'].endswith(s)]
                f['length'] = base.size(im, dst)
            elif slot:
                f['binding'] = im.dynamic[dst]
                if f['binding'] == 'memcmp':
                    f['role'] = 'memcmp'
                    loads[operand.split(',')[0]] = len(fields)
                else:
                    if im.node:
                        callee, label = SLOTS[dst]
                        require(hex(callee) == f['binding'], 'slot changed')
                    else:
                        callee = int(f['binding'], 16)
                        label, = {s for _, s in SLOTS.values() if s in symbol.name}
                    f.update(role=label, length=base.size(im, callee))
            fields.append(f)
        if op == 'call':
            idx = len(fields)-1 if direct or 'rip' in operand else loads.pop(operand)
            calls.append([i.address, idx, fields[idx]['role']])
            op += ' got' if 'rip' in operand else ''
        elif not op.startswith('j'):
            op += ' ' + re.sub(r'\[rip [+-] 0x\w+\]', '[rip]', operand)
        seq.append(op)
    if not im.node:
        require({p-a for p in text if a <= p < a+len(data)} == {f['offset'] for f in fields},
                'unaccounted relocation')
    key = 'target_va' if im.node else 'probe_va'
    meta = im.extract(a, len(data), [dict(f, **{key:f['va']}) for f in fields])
    return dict(extent=meta, body=data.hex(), instructions=len(seq), calls=calls, fields=fields), seq


def enrich(node, im, info):
    pool = {node.read(k, n):k for k,n in LITERALS.items()}
    for field in info['fields']:
        if 'role' in field:
            continue
        p = field['va']
        for val, k in pool.items():
            if im.read(p,len(val)) == val:
                field.update(literal=k, value=val.hex())
                break
        else:
            if im.read(p,24) in (struct.pack('<QQQ', 0,8,8), struct.pack('<QQQ', 0,0,1)):
                count = 2 if im.read(p+8,1) == b'\x08' else 1
                field['vtable'] = [im.dynamic[p+24+8*j] for j in range(count)]
                field['lengths'] = [base.size(im,int(q,16)) for q in field['vtable']]
            elif p in im.dynamic and int(im.dynamic[p],16) in im.frames:
                field.update(initializer=im.dynamic[p], state=im.read(p+24,4).hex())
            elif p-24 in im.dynamic and int(im.dynamic[p-24],16) in im.frames:
                field.update(cell=p-24)
            else:
                field['location'] = base.v.meaning(im.data, im.sections, im.dynamic, None, 2, p)


def qualified(node, im, t, a, destinations, text, syms):
    x, y = base.body(node,t), base.body(im,a)
    require(len(x) == len(y) == im.symbols[a][1], 'helper extent')
    rows = []
    places = sorted(p for p in text if a <= p < a+len(y))
    for pc, target in zip(places, destinations, strict=True):
        off = pc-a
        dst = base.destination(y,a,off)
        require(base.destination(x,t,off) == target, 'helper reference')
        kind, add, idx = text[pc]
        sym = syms.get_symbol(idx)
        key = dict(offset=off,width=4,type=kind,addend=add,symbol=sym.name,
                   target_va=target,probe_va=dst)
        if target == 0x63fe330:
            base.pc_rela(text,syms,pc,dst-pc-4,2)
            loc = [base.v.meaning(m.data,m.sections,m.dynamic,None,2,v)
                   for m,v in [(im,dst),(node,target)]]
            require(loc[0] == loc[1] and '/rustc/' in loc[0], 'panic location')
            key['location'] = loc[0]
        else:
            require((kind,add) == (9,-4), 'helper slot')
            if target == base.MEM:
                require(node.dynamic[target] == im.dynamic[dst] == sym.name == 'memcmp','import')
            else:
                fn,label = {0x64df830:(0x1680c10,'unwrap_failed'),
                            0x64dffd0:(0x5c9d1a0,'panic_poisoned')}[target]
                require(node.dynamic[target] == hex(fn) and fn in node.frames and
                        im.dynamic[dst] == hex(sym['st_value']) and label in sym.name,'panic GOT')
                key.update(node_fn=fn,probe_fn=sym['st_value'])
        rows.append(key)
    return base.checked_match(node,im,t,a,rows)


def validate_shape(data, start, tag, out):
    code = list(DIS.disasm(data, start))
    require(sum(i.size for i in code) == len(data), 'decode')
    seq = [i.mnemonic+' '+i.op_str for i in code]
    initial = 'rcx' if start == START else tag
    require(f'movabs {initial}, 0x8000000000000019' in seq and
            (initial == tag or 'mov rsi, rcx' in seq) and
            f'lea rax, [{tag} - 0x12]' in seq and f'add {tag}, -0x14' in seq,
            'receipt variants')
    stores = [(i.operands[0].mem.disp, i.operands[0].size) for i in code
              if i.mnemonic.startswith('mov') and i.operands[0].type == capstone.x86.X86_OP_MEM
              and i.reg_name(i.operands[0].mem.base) == out]
    required = [(0,8),(8,16),(24,16),(40,8),(48,16),(64,4),(68,16),(84,4),
                (176,8),(184,8),(192,8),(200,16),(216,4)]
    require(set(required) <= set(stores), 'receipt writes')
    return required


def child_copy(data, start, site):
    code = list(DIS.disasm(data, start))
    require(sum(i.size for i in code) == len(data), 'child decode')
    index = next((n for n,i in enumerate(code) if i.address == site), 0)
    require(index >= 7 and code[index].mnemonic == 'call', 'child site')
    # Both builds use this indexed addressing mode. The copy has two stores.
    reg, off = ('rbp', 0x60) if start == START else ('rbx', 0x70)
    seq = [i.mnemonic+' '+i.op_str for i in code]
    load = f'lea {reg}, [rsp + {off:#x}]'
    require(load in seq[:index], 'stack pointer')
    origin = seq.index(load)
    for i in code[origin+1:index]:
        require(not {i.reg_name(r) for r in i.regs_access()[1]} &
                {reg, 'e'+reg[1:], reg[1:], reg[1:]+'l'}, 'pointer clobbered')
    require(seq[index-7:index-2] == [
        'lea rax, [rdx + rdx*4]',
        'mov edx, dword ptr [rcx + rax*4 + 0x18]',
        f'mov dword ptr [rsp + {off+16:#x}], edx',
        'movups xmm0, xmmword ptr [rcx + rax*4 + 8]',
        f'movaps xmmword ptr [rsp + {off:#x}], xmm0',
    ] and seq[index-1] == f'mov rsi, {reg}', '20-byte child copy')
    return dict(pointer=code[origin].address, stack_offset=off,
                block=code[index-7].address, site=site)


def overflow_edges(blob, x):
    """Follow the saved signed overflow bit through the repeated gap report."""
    start = x['extent']['start']
    ins = list(DIS.disasm(blob, start))
    at = {i.address:n for n,i in enumerate(ins)}
    require(sum(i.size for i in ins) == len(blob), 'gap decode')
    events = [at[x['calls'][n][0]] for n in (5,6,18,20,21)]
    available, force, first, second, last = events
    require([x['calls'][n][2] for n in (18,20,21)] == ['report']*3, 'gap calls')

    def edge(idx, op):
        i = ins[idx]
        require(i.mnemonic == op and i.operands[0].imm in at, 'gap edge')
        return at[i.operands[0].imm]

    def linear(begin, call):
        require(begin < call and all(i.mnemonic != 'call' and not i.mnemonic.startswith('j')
                                     for i in ins[begin:call]), 'report block')

    saved, = [n for n in range(available, force) if ins[n].mnemonic == 'seto']
    flag = ins[saved].op_str
    require(ins[saved-1].mnemonic == 'sub', 'sub overflow')
    linear(edge(saved+1,'jo'), first)
    resume = edge(first+3, 'jmp')
    require(resume == saved+3, 'gap resume')
    test, = [n for n in range(resume,force) if ins[n].mnemonic == 'test'
             and ins[n].op_str == f'{flag}, {flag}']
    # No write to either alias along the fallthrough or the first report path.
    family = {'bl','bh','bx','ebx','rbx'} if flag == 'bl' else {'bpl','bp','ebp','rbp'}
    require(flag in ('bl','bpl'), 'flag storage')
    for i in ins[saved+1:test]+ins[edge(saved+1,'jo'):first+3]:
        require(not {i.reg_name(r) for r in i.regs_access()[1]} & family, 'saved bit lost')
    linear(edge(test+1, 'jne'), second)
    hot, = [n for n in range(test+2,force) if ins[n].mnemonic == 'jo']
    cold, = [n for n in range(second+1,last) if ins[n].mnemonic == 'jno']
    require(ins[hot-1].mnemonic == ins[cold-1].mnemonic == 'add' and
            ins[hot-1].op_str == ins[cold-1].op_str and
            ins[hot-1].op_str.startswith('qword ptr [rsp + '), 'repeated addition')
    require(edge(hot,'jo') == cold+1 and edge(cold,'jno') == hot+1 and
            ins[hot+1].mnemonic == 'mulsd', 'overflow join')
    linear(cold+1,last)
    back = next(n for n in range(last+1,len(ins)) if ins[n].mnemonic.startswith('j'))
    require(edge(back,'jmp') == hot+1, 'addition report resume')
    return {name:ins[idx].address for name,idx in [
        ('saved',saved), ('first',first), ('checked',test), ('second',second),
        ('normal_add',hot-1), ('cold_add',cold-1), ('addition_report',last), ('join',hot+1)]}


def call_forms(x):
    blob = bytes.fromhex(x['body'])
    a = x['extent']['start']
    result = []
    for pc, _, role in x['calls']:
        op = blob[pc-a:pc-a+2]
        form = 'direct' if op[0] == 0xe8 else 'slot' if op == b'\xff\x15' else 'register'
        result.append([role, form])
    return result


def check_walk(x, target, borrowed):
    data = bytes.fromhex(x['body'])
    start = x['extent']['start']
    require(call_forms(x) == call_forms(target) and len(x['calls']) == 34, 'call roles/forms')
    locs = [f['location'] for f in x['fields'] if '/rustc/' in f.get('location', '')]
    require(sorted(locs) == sorted(f['location'] for f in target['fields']
                                   if '/rustc/' in f.get('location', '')) and
            sorted(l.split('navigate.rs:')[-1] for l in locs if 'navigate.rs:' in l)
            == ['161:36','534:47'], 'iterator locations')
    code = list(DIS.disasm(data, start))
    require(code[6].mnemonic == 'sub' and code[6].op_str == 'rsp, 0x188', 'stack frame')
    site, _, role = x['calls'][1]
    require(role == 'vault_amount', 'child callee')
    if borrowed:
        reject(child_copy, data, start, site)
        i = next(n for n,k in enumerate(code) if k.address == site)
        require([k.mnemonic+' '+k.op_str for k in code[i-4:i-1]] == [
            'lea rax, [rdx + rdx*4]', 'lea rsi, [rcx + rax*4]', 'add rsi, 8'], 'borrow')
        return dict(borrow=code[i-4].address, site=site)
    return child_copy(data, start, site)


def audit(node, im, target, info, units):
    fields = info['fields']
    text, syms = base.relocs(ELFFile(io.BytesIO(im.data)), 'text')
    def literals(x):
        return collections.Counter(f['literal'] for f in x['fields'] if 'literal' in f)
    require(literals(info) == literals(target) and set(literals(info)) == set(LITERALS),
            'constants')
    table, = {tuple(f['vtable']) for f in fields if len(f.get('vtable',[])) == 2}
    search, = {f['va'] for f in fields if f.get('role') == DIRECT[base.SEARCH]}
    info['helpers'] = [qualified(node,im,base.SEARCH,search,[base.MEM]*5,text,syms)]
    for t,k in zip((0x1568980,0x155fd80),table,strict=True):
        info['helpers'].append(qualified(node,im,t,int(k,16),[0x63fe330,0x64df830,0x64dffd0],
                                         text,syms))
    expected = [r[2] for r in target['calls']]
    # Repeated gap overflow is marked hot in the probe, ahead of the first force.
    if units in (1,2):
        expected.insert(6,expected.pop(20))
    if units in ('counted','borrowed'):
        info['walk'] = check_walk(info, target, units == 'borrowed')
    elif units == 1:
        require(expected.pop(23) == 'unwrap_failed', 'iterator control')
    else:
        expected[12] = '7get_mut'
        helper, = [f['va'] for f in fields if f.get('role') == '7get_mut']
        extra, seq = inspect(im,helper)
        require([r[2] for r in extra['calls']] == ['memcmp'] and
                any('0x218]' in s for s in seq) and any('0x2f6]' in s for s in seq) and
                'mov edx, 0x14' in seq, 'outlined key search')
        info['outlined'] = extra
    require([r[2] for r in info['calls']] == expected, 'settlement calls')
    for x,m in [(target,node),(info,im)]:
        edge, = x['extent']['edges']
        require(edge['site'] == next(pc for pc,_,s in x['calls'] if s == 'unwrap_failed') and
                m.read(edge['landing'],2) == b'\x0f\x0b','child unwind')
        force, = {f['va'] for f in x['fields'] if 'initializer' in f}
        require([f['state'] for f in x['fields'] if 'initializer' in f] == ['03000000']*2 and
                [f['cell'] for f in x['fields'] if 'cell' in f] == [force]*4, 'lazy cell')
    tag, out, metrics = {
        1: ('rsi', 'rdi', (4415,938,391)),
        2: ('rdx', 'r13', (4278,904,484)),
        'counted': ('r12', 'r13', (4327,918,354)),
        'borrowed': ('r14', 'rdx', (4423,930,398)),
    }[units]
    a = info['extent']['start']
    info['receipt_fields'] = validate_shape(base.body(im,a),a,tag,out)
    require((info['bytes'],info['instructions'],info['aligned']) ==
            metrics, 'probe drift')


def measure(node, path, left, target, units):
    im = base.Image(path.read_bytes(),False)
    a, = [pc for pc,(name,_) in im.symbols.items() if name.endswith('6settle')]
    info, right = inspect(im,a)
    enrich(node,im,info)
    m = difflib.SequenceMatcher(None,left,right,autojunk=False)
    info['aligned'] = sum(r.size for r in m.get_matching_blocks())
    info['bytes'] = base.size(im,a)
    info['raw_equal_at_offset'] = sum(x==y for x,y in zip(base.body(node,START),base.body(im,a)))
    info['codegen_units'] = 2 if units == 2 else 1
    audit(node,im,target,info,units)
    return info


def main():
    first, second, *extra = map(Path, sys.argv[1:])
    data = Path('artifacts/node/115/hl-node').read_bytes()
    require(base.digest(data) == base.SHA, 'wrong #115 digest')
    node = base.Image(data,True)
    target,left = inspect(node,START)
    require((base.size(node,START),len(left),len(target['calls'])) == (END-START,954,34), 'scope')
    enrich(node,node,target)
    blob = base.body(node,START)
    target['receipt_fields'] = validate_shape(blob,START,'rsi','r12')
    for site in [0x44b006f,0x44b0089,0x44b00d6]:
        bad = bytearray(blob)
        bad[site-START] ^= 1
        reject(validate_shape,bad,START,'rsi','r12')
    result = dict(sha256=base.SHA,caller=caller(node),target=target,builds=[])
    for units in (1,2):
        probe = measure(node,first/f'probe{units}',left,target,units)
        require(probe == measure(node,second/f'probe{units}',left,target,units), 'build drift')
        result['builds'].append(probe)
    if extra:
        c, d = extra
        require(target['calls'][1][0] == 0x44af596, 'child call')
        result = dict(sha256=base.SHA, start=START, end=END)
        result['walk'] = check_walk(target, target, False)
        result['overflow'] = overflow_edges(blob, target)
        for site in [0x44af844,0x44af906,0x44af926,0x44b01ec,0x44b01f2,0x44b0234]:
            bad = bytearray(blob)
            bad[site-START] ^= 1
            reject(overflow_edges, bad, target)
        result['forms'] = call_forms(target)
        for site in [0x44af3c4,0x44af57d,0x44af581,0x44af585,0x44af58a,0x44af58f,0x44af595]:
            bad = bytearray(blob)
            bad[site-START] ^= 1
            reject(child_copy, bad, START, 0x44af596)
        for kind in ('counted','borrowed'):
            probe = measure(node,c/kind,left,target,kind)
            require(probe == measure(node,d/kind,left,target,kind), 'walk drift')
            if kind == 'counted':
                probe['overflow'] = overflow_edges(bytes.fromhex(probe['body']), probe)
            result[kind] = probe
    print(json.dumps(result,indent=2,sort_keys=True))


if __name__ == '__main__':
    main()
