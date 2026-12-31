"""RE-009 #3923, static #115 live timer and growth cleanup comparison. MIT."""
import argparse
import contextlib
import io
import re
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_RSP, X86_REG_RAX, X86_REG_RCX

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-abci-replay-timers'))
import measure as replay
from measure import (bind, build, compare, iterator_block, refs, require,
                     run, sha, symbol_name, unwind)

PATHS = [(0x2dcdfa0, 0x24c1690, 0x24a8510, 0x239c8a0, 0x28ae260, 0x64e5120),
         (0x2dce720, 0x24c3a60, 0x24a7ef0, 0x239b320, 0x28ae690, 0x64e5110)]
DROPS = [(0x24aabb0, 0x24ab9b0, 0x24ab420), (0x24298f0, 0x242aa80, 0x242a830)]


def lines(ins):
    return [f'{i.address:#x} {i.mnemonic} {i.op_str}'.strip() for i in ins]


def track(t, code, tree):
    """Keep byte origins across quorum copy, payload moves, and final Vec writes."""
    ins = {i.address: i for i in t.disassemble(0, code)}
    row, by_key, keep, digest, converted = ((24, 0xa0, 0xc0, 0x180, 0x1a8) if tree
                                           else (16, 0x90, 0x190, 0x170, 0xb0))
    q, once, build_at, end, copy, finish = ((0x4df, 0x54d, 0x62b, 0x693, 0x6ad, 0x6f2)
                                            if tree else (0x1dc, 0x24a, 0x4b4, 0x512, 0x52c, 0x571))
    stack, live, out = {}, {}, {}
    # 0..95 index the 96-byte selection, 96..127 the map builder output.
    stack.update({row+i: i for i in range(96)})
    def transfer(i, base=None, final=False):
        require(i.mnemonic in ('movaps', 'movups', 'mov'), lines([i]))
        dst, src = i.operands
        load = src.type == X86_OP_MEM
        mem, reg = (src, dst) if load else (dst, src)
        require(mem.type == X86_OP_MEM and reg.type == X86_OP_REG and
                mem.size == reg.size and mem.size in (8, 16), lines([i]))
        addr = mem.mem
        space, offset = stack, addr.disp
        if addr.base == X86_REG_RAX and final:
            require(not load and addr.index == X86_REG_RCX and addr.scale == 1, 'Vec index')
            space = out
        else:
            require(addr.index == 0, 'stack index')
            if addr.base == X86_REG_RAX:
                require(load and base is not None, 'selection base')
                offset += base
            else:
                require(addr.base == X86_REG_RSP, 'stack base')
        span = range(offset, offset+mem.size)
        if load:
            live[reg.reg] = [space[k] for k in span]
        else:
            space.update(zip(span, live[reg.reg], strict=True))

    def block(a, b):
        seq = [i for k, i in ins.items() if a <= k < b]
        require(seq[0].address == a and seq[-1].address+seq[-1].size == b, (a, b))
        return seq

    def read(base, n):
        return [stack[base+i] for i in range(n)]

    for i in block(q, once):
        transfer(i)
    require(read(by_key, 32) == list(range(32)) and read(keep, 32) == list(range(32, 64))
            and read(digest-32, 64) == list(range(32, 96)), 'selection copies')
    # Only retain the selection slots that survive the intervening calls.
    stack = {i: stack[i] for i in range(digest-32, digest+32)}
    stack.update({converted+i: 96+i for i in range(32)})
    live.clear()
    lea = ins[build_at]
    require(lea.mnemonic == 'lea' and lea.op_str.startswith('rax, [rsp + '), 'row base')
    base = lea.operands[1].mem.disp
    require(base in (digest-32, digest), 'digest or map base')
    scratch = digest-0x80
    for i in block(0x63c if tree else 0x4c0, end):
        if i.mnemonic == 'mov':
            continue
        transfer(i, base)
    key = ['key']*8
    if tree:
        require(ins[0x66b].op_str == 'rax, qword ptr [rsp + 0x10]' and
                ins[0x670].op_str == 'qword ptr [rsp + 0x18], rax', 'tree key')
    else:
        require(ins[0x4ef].op_str == 'qword ptr [rsp + 0x10], r15', 'ring key')
    stack.update({row+i: x for i, x in enumerate(key)})
    expected = key + list(range(96, 128)) + list(range(32, 96))
    require(read(row, 104) == expected, 'row origin')
    spill = {k: v for k, v in stack.items() if scratch <= k < scratch+64}
    require(spill in [{scratch+j+i: 32+j+i for i in range(32)} for j in (0, 32)], 'spill')
    live.clear()
    require(ins[copy-4].mnemonic == 'imul' and ins[copy-4].op_str.endswith(', 0x68'), 'stride')
    for i in block(copy, finish):
        transfer(i, final=True)
    require(out == dict(enumerate(expected)), 'Vec copy')
    return dict(row=row, spill_start=min(spill), spill_sources=[min(spill.values()), max(spill.values())],
                output=expected, selection=lines(block(q, once)), moves=lines(block(build_at, end)),
                append=lines(block(copy, finish)))


def successors(t, native, frame, tree):
    # Both compiled paths have identical instructions here outside the bound operands.
    ins = list(t.disassemble(0, native))
    start, grow, pad, resume = ((0x693, 0x69f, 0x7c6, 0x800) if tree
                                else (0x512, 0x51e, 0x5d5, 0x60f))
    paths = []
    for entry in (start, pad):
        pc = entry
        trace = []
        while True:
            i = next(i for i in ins if i.address == pc)
            trace.append(i)
            require(len(trace) < 100, 'termination')
            for op in i.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP:
                    require(not op.mem.index and op.mem.disp+op.size <= (0x100 if tree else 0xf0),
                            'scratch read or address')
            if i.mnemonic == 'ret' or pc == resume:
                break
            pc += i.size
            if i.mnemonic == 'jmp':
                pc = i.operands[0].imm
            elif i.mnemonic.startswith('j'):
                require(i.mnemonic == 'jne' and pc+9 == i.operands[0].imm and pc+3 == grow,
                        'skip growth joins normal trace')
        paths.append(lines(trace))
    require(any(a <= grow < a+n and p == pad for a, n, p, _ in frame['sites']), 'growth pad')
    require(paths[1][1].endswith('lea rdi, [rsp + '+('0x18' if tree else '0x10')+']'),
            'drop pointer')
    return paths


def destinations(tree, quorum, growth):
    row, keep, first = DROPS[tree]
    # Same ABI and order as replay. Live scans have separate CGU destinations.
    changes = {0x5b7a830: 0x2357040, 0x4dc0330: 0x2dafd30, 0x4d31c60: 0x1d63370,
               0x51b0710: row, 0x57d8f70: row, 0x51b2160: keep, 0x57d86d0: keep,
               0x51b1a10: first, 0x57d8190: first}
    return [(k, name, changes.get(v, v)) for k, name, v in replay.destinations(tree, quorum, growth)]


def glue(root, token):
    # With external linkage the relocation names the object symbol rather
    # than its .data.rel.ro section. Resolve either representation.
    copies = []
    for path in sorted(root.glob('timers.timers*.rcgu.o')):
        for name, code, fields in replay.functions([path], token):
            obj = unwind.Object(path.read_bytes())
            sec, off, size = next((s, o, n) for names, s, o, n in obj.functions() if name in names)
            require(size == len(code), 'symbol size')
            pool = {}
            with path.open('rb') as fp:
                elf = replay.ELFFile(fp)
                for r, sym in fields:
                    if r['kind'] != 2 or token in ('vtable.shim', 'Once15call_once_force'):
                        continue
                    section = sym
                    if elf.get_section_index(sym) is None:
                        entry, = elf.get_section_by_name('.symtab').get_symbol_by_name(sym)
                        require(entry['st_value'] == 0 and entry['st_size'] == 24, 'Location extent')
                        section = elf.get_section(entry['st_shndx']).name
                    pool[sym] = replay.location(elf, section)
            copies.append((name, code, fields, obj.frame(sec, off), pool))
    require(copies and all(item == copies[0] for item in copies), token)
    return copies[0]


def data_item(elf, name):
    """Read a whole single-object section, retaining its absolute relocations."""
    idx = elf.get_section_index(name)
    if idx is None:
        sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(name)
        idx = sym['st_shndx']
        require(sym['st_value'] == 0 and sym['st_size'] == elf.get_section(idx)['sh_size'],
                'data symbol extent')
    section = elf.get_section(idx)
    rels, = [s for s in elf.iter_sections() if s['sh_type'] == 'SHT_RELA' and s['sh_info'] == idx]
    fields = {}
    for r in rels.iter_relocations():
        pos = r['r_offset']
        sym = elf.get_section(rels['sh_link']).get_symbol(r['r_info_sym'])
        require(r['r_info_type'] == 1 and r['r_addend'] == 0 and sym['st_value'] == 0 and
                pos not in fields and section.data()[pos:pos+8] == bytes(8), 'R_X86_64_64')
        fields[pos] = sym.name or elf.get_section(sym['st_shndx']).name
    return section.data(), fields


def once_data(root, table, cell, where, failure):
    candidates = []
    for path in sorted(root.glob('timers.timers*.rcgu.o')):
        with path.open('rb') as fp:
            elf = replay.ELFFile(fp)
            syms = elf.get_section_by_name('.symtab').get_symbol_by_name(table) or []
            if not any(isinstance(s['st_shndx'], int) for s in syms):
                continue
            result = {name: data_item(elf, sym) for name, sym in
                      [('table', table), ('cell', cell), ('force', where), ('failure', failure)]}
            path_name = result['force'][1][0]
            require(result['force'][1] == result['failure'][1] == {0: path_name}, 'Location file')
            path_sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(path_name)
            result['path'] = elf.get_section(path_sym['st_shndx']).data()
            candidates.append(result)
    one, = candidates
    return one


def map_cleanup(t, a, tree, sites, code):
    """Which maps does the common landing pad own at each protected call?"""
    test, cold, remap, pad, retained, first = ((0x54d, 0x77d, 0x600, 0x7db, 0xc0, 0xa0)
                                               if tree else (0x24a, 0x58c, 0x489, 0x5ea, 0x190, 0x90))
    ins = {i.address: i for i in t.disassemble(0, code)}
    dest = refs(t, a, code)
    require(ins[test].op_str.startswith('eax, dword ptr [rip') and dest[test+2] == 0x64f01d8 and
            lines([ins[test+6], ins[test+8], ins[cold+68]]) ==
            [f'{test+6:#x} test eax, eax', f'{test+8:#x} jne {cold:#x}',
             f'{cold+68:#x} jmp {test+14:#x}'], 'force and rejoin')
    require(ins[pad+3].op_str == f'rdi, [rsp + {retained:#x}]' and
            ins[pad+21].op_str == f'rdi, [rsp + {first:#x}]' and
            [dest[pad+12], dest[pad+30]] == list(DROPS[tree][1:]) and
            ins[pad+16].op_str == 'bpl, bpl' and ins[pad+16].mnemonic == 'test' and
            ins[pad+19].mnemonic == 'je' and ins[pad+19].operands[0].imm == pad+34 and
            dest[pad+38] == 0x63f0a50, 'cleanup order')
    results = {}
    for name, flag, call, callee, owns in [('force', cold+28, cold+62, 0x64df9f0, True),
                                            ('remap', remap, remap+15, 0x2357040, False),
                                            ('collect', remap+20, remap+38, 0x2dafd30, False)]:
        seq = [i for k, i in ins.items() if flag <= k <= call]
        require(seq[0].address == flag and seq[-1].address == call and seq[-1].mnemonic == 'call'
                and dest[call+(2 if owns else 1)] == callee and
                all(i.mnemonic in ('lea', 'mov') and i.op_str.split(',')[0] in
                    ('rdi', 'rdx', 'rsi', 'rcx', 'r8', 'esi') for i in seq[1:-1]), 'flag lifetime')
        require((seq[0].mnemonic, seq[0].op_str) ==
                (('mov', 'bpl, 1') if owns else ('xor', 'ebp, ebp')), 'ownership flag')
        require([(p, action) for lo, n, p, action in sites if lo <= call < lo+n] == [(pad, 0)],
                'map landing pad')
        results[name] = dict(instructions=lines(seq), drop_offsets=[retained, first] if owns else [retained])
    results['landing'] = lines(i for k, i in ins.items() if pad <= k <= pad+37)
    return results


def check_once(t, tmp, doc, pair, check):
    def common(va):
        names = {r['symbol'] for p in PATHS for a in p[2:4]
                 for r in doc['records'][hex(a)]['bindings'] if r['effective_va'] == hex(va)}
        name, = names
        return name

    shim = pair('vtable.shim')
    closure = pair('Once15call_once_force')
    roles = [(2, 'anon.', 0x63fe330), (9, 'unwrap_failed', 0x64df830),
             (9, 'panic_poisoned', 0x64dffd0)]
    for va, item in [(0x1568980, shim), (0x155fd80, closure)]:
        check(va, item, roles)
    require(shim[1:3] == closure[1:3], 'indistinguishable object text and targets')
    args = (common(0x63fe250), common(0x64f01c0), common(0x63fe278), shim[2][0][1])
    require(common(0x64f01d8) == args[1], 'Once state belongs to cell')
    data = once_data(tmp/'a', *args)
    require(data == once_data(tmp/'b', *args), 'Once data unstable')
    for key, va in [('force', 0x63fe278), ('failure', 0x63fe330)]:
        require(data[key][0] == t.read(va, 24) and t.relative[va] == 0x44e31f, key)
    require(data['path'] == t.read(0x44e31f, 76)+bytes(1), 'once.rs path')
    cell, init = data['cell']
    require(cell == t.read(0x64f01c0, 32) and list(init) == [0] and
            'FnOnce9call_once' in init[0] and t.relative[0x64f01c0] == 0x1568de0,
            'initializer boundary')
    table, fields = data['table']
    require(table == t.read(0x63fe250, 40) == struct.pack('<5Q', 0, 8, 8, 0, 0) and
            fields == {24: shim[0], 32: closure[0]}, 'object table')

    def slots(values, dispatch):
        require(values == {24: 0x1568980, 32: 0x155fd80}, 'vtable slots')
        require(dispatch == 'call qword ptr [rax + 0x20]', 'dispatch offset')

    slots_va = {i: t.relative[0x63fe250+i] for i in range(0, 40, 8) if 0x63fe250+i in t.relative}
    ins = {i.address: i for i in t.disassemble(0x5c87d50, t.body(0x5c87d50))}
    dispatch = [ins[a] for a in (0x5c87d61, 0x5c87e40, 0x5c87e44)]
    save, load, call = [i.mnemonic+' '+i.op_str for i in dispatch]
    require((save, load) == ('mov qword ptr [rbp - 0x50], rcx',
                             'mov rax, qword ptr [rbp - 0x50]'), 'saved table')
    slots(slots_va, call)
    for vals, op, expected in [({24: slots_va[32], 32: slots_va[24]}, call, 'vtable slots'),
                               (slots_va, call.replace('0x20', '0x18'), 'dispatch offset')]:
        try:
            slots(vals, op)
        except ValueError as exc:
            require(str(exc) == expected, 'wrong rejection')
        else:
            raise ValueError('wrong Once dispatch accepted')
    callers = {}
    for p in PATHS:
        for a, off in zip(p[2:4], (0x5b2, 0x7a3), strict=True):
            record = doc['records'][hex(a)]
            sites = record['native_frame']['sites']
            tree = a == p[3]
            require(t.disassemble(off, t.body(a)[off:off+7])[0].op_str.startswith('rcx, [rip') and
                    refs(t, a)[off+3] == 0x63fe250 and refs(t, a)[off+26] == 0x64df9f0,
                    'caller table')
            callers[hex(a)] = map_cleanup(t, a, tree, sites, t.body(a))
            for pos, value, error in [(off-8, 0, 'ownership flag'),
                                      ((0x7db if tree else 0x5ea)+19, 0x75, 'cleanup order')]:
                bad = bytearray(t.body(a))
                bad[pos] = value
                try:
                    map_cleanup(t, a, tree, sites, bad)
                except ValueError as exc:
                    require(str(exc) == error, (error, exc))
                else:
                    raise ValueError('incorrect cleanup accepted')
    print('All four map pads: force drops both, remap and collect drop retained only')
    print('Four cleared force flags and four reversed cleanup branches rejected')
    doc['once'] = dict(objects=data, native_slots=slots_va, dispatch=lines(dispatch), callers=callers)
    print('Once: 40-byte table, +24 shim 0x1568980, +32 closure 0x155fd80, both Locations')
    print('Once: crossed slots and +24 dispatch rejected, initializer 0x1568de0 opaque')


def measure(t, tmp):
    replay.HERE = HERE  # Reuse the locked replay build with this packet's timers.rs.
    run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-j4',
         '--manifest-path', (replay.PROBE / 'Cargo.toml').relative_to(Path.cwd()),
         '-p', 'support', '--target-dir', tmp], tmp)
    src = build(tmp, 'a')
    require(src == build(tmp, 'b'), 'unstable timers')
    image = unwind.Image(t.data)
    relative = {**replay.RELATIVE, 0x642fba8: 0x43a956, 0x642fc20: 0x43a956,
                0x63fe330: 0x44e31f, 0x64dffd0: 0x5c9d1a0, 0x63fe268: 0x1568980}
    require(all(t.relative[k] == v for k, v in relative.items()), 'RELATIVE')
    require(replay.imports(t)[0x63f0a50] == '_Unwind_Resume', 'resume')
    require(t.read(0x459718, 8) == struct.pack('<d', 60.) and
            t.read(0x44e31f, 76).endswith(b'once.rs') and
            struct.unpack('<QII', t.read(0x63fe280, 16)) == (76, 219, 20), 'constants')
    doc = dict(target_sha256=replay.SHA, paths=PATHS, relative=relative, records={})

    def check(a, item, roles, differences=0):
        name, code, fields, frame, pool = item
        native = t.body(a)
        bindings = bind(t, a, item, roles)
        result = compare(code, native, [r for r, _ in fields])
        diff = result['non_relocation_difference_offsets']
        require(len(diff) == differences, (hex(a), diff))
        placed = bytearray(code)
        for r in bindings:
            pos = r['offset']
            struct.pack_into('<i', placed, pos, int(r['effective_va'], 16)-(a+pos+4))
        require([i for i in range(len(native)) if placed[i] != native[i]] == diff, 'placement')
        target = image.frame(a)
        linked = dict(frame)
        if frame['personality']:
            require(frame['personality'] == 'rust_eh_personality' and
                    target['personality'] == '0x5cad7b0', 'personality')
            linked['personality'] = target['personality']
        status = unwind.cause(linked, target)
        require(status in ('equal', 'padding') and frame['sites'] == target['sites'], (a, status))
        record = dict(fde=t.fdes[a], symbol=name, source=code.hex(), target=native.hex(),
                      source_sha256=sha(code), target_sha256=sha(native), bindings=bindings,
                      comparison=result, source_frame=frame, native_frame=target, unwind=status)
        key = hex(a)
        if key in doc['records']:
            require(a == 0x2478910 and differences == 0, 'unexpected duplicate')
            record['other_profile'] = doc['records'][key]
        doc['records'][key] = record
        print(hex(a), 'raw', result['raw_equal_bytes'], '/', len(code), 'outside', len(fields),
              'RELA', result['equal_non_relocation_bytes'], '/', result['non_relocation_bytes'],
              'remaining', len(diff), 'unwind', status)
        return record

    for scan, ring, callback, step, quorum, growth in PATHS:
        require(refs(t, scan)[0xbb] == ring and refs(t, scan)[0x247] == step and
                refs(t, ring)[0x68] == refs(t, ring)[0xfd] == callback, 'scan paths')
        for tree, a in enumerate([callback, step]):
            item = src['ExtractIf' if tree else 'ring']
            record = check(a, item, destinations(tree, quorum, growth), 22 if tree else 23)
            it, lo, hi = (0x595, 0x62b, 0x693) if tree else (0x291, 0x4b4, 0x512)
            require(all(it <= k < it+22 or lo <= k < hi
                        for k in record['comparison']['non_relocation_difference_offsets']), 'residuals')
            for side, data in [('native', t.body(a)), ('object', item[1])]:
                record[side+'_trace'] = dict(iterator=iterator_block(t, data, it),
                                             row=track(t, data, tree))
            record['successors'] = successors(t, t.body(a), record['native_frame'], tree)
            bad = bytearray(t.body(a))
            i = t.disassemble(hi-5, bad[hi-5:hi])[0]
            bad[i.address+i.modrm_offset] ^= 8
            try:
                track(t, bad, tree)
            except ValueError as exc:
                require('row origin' in str(exc), exc)
            else:
                raise ValueError('swapped digest half accepted')
            print(hex(a), 'null/present roots, 104 byte origins, growth/return and cleanup checked')

    def pair(symbol, tags='ab'):
        one, two = [glue(tmp/tag, symbol) for tag in tags]
        require(one == two, 'unstable '+symbol)
        return one

    check_once(t, tmp, doc, pair, check)
    row = pair('drop_in_place$LT$timers..Row$GT$')
    small, large = [pair('timers..Map$LT$$u5b$u8$u3b$$u20$'+width+'$') for width in ('20', '32')]
    remove = pair('18remove_kv_tracking')
    alloc = (9, '_rjem_sdallocx', 0x64df4a0)
    fail = (9, 'unwrap_failed', 0x64df830)
    nxt = [symbol_name(x[2][1][1]) for x in (small, large)]
    tree_name = symbol_name(row[2][0][1])
    require('BTreeMap' in tree_name and '4drop' in tree_name and nxt[0] != nxt[1]
            and all('dying_next' in n for n in nxt), 'tree callees')
    for r, s, l in DROPS:
        check(r, row, [(4, tree_name, 0x2478910), alloc, alloc, (4, nxt[0], 0x2448aa0),
                       (4, small[0], s), (4, '_Unwind_Resume', 0x63f0a50),
                       (9, 'panic_in_cleanup', 0x64df4c0)])
        check(s, small, [alloc, (4, nxt[0], 0x2448aa0)])
        check(l, large, [alloc, (4, nxt[1], 0x24444f0)])
    check(0x1d63370, remove, [(4, '14remove_leaf_kv', 0x1d4ce60)]*2)
    locations = [(2, 'anon.', 0x642fba8), fail, (2, 'anon.', 0x642fc20), fail]

    def navigate(va, item, count, diff=0):
        rec = check(va, item, [alloc]*4+locations[:count*2], diff)
        for (field, sym), (_, _, addr) in zip(item[2][4::2], locations[::2][:count], strict=True):
            data, path = item[4][sym]
            require(data == t.read(addr, 24) and path == t.read(t.relative[addr], len(path)),
                    'navigate location')
        rec['locations'] = item[4]

    navigate(0x2478910, pair(tree_name), 1, 14)
    build(tmp, 'c', units=2)
    build(tmp, 'd', units=2)
    for name, a, other in [(nxt[0], 0x2448aa0, 0x24444f0), (nxt[1], 0x24444f0, 0x2448aa0)]:
        it = pair(name, 'cd')
        navigate(a, it, 2)
        wrong = compare(it[1], t.body(other), [r for r, _ in it[2]])
        require(len(wrong['non_relocation_difference_offsets']) == 230, 'crossed iterator')
        print(hex(a), 'swapped iterator differs at 230 bytes outside RELA')
    # Follow the two-unit row glue used by the outer drains. Both nested
    # destructor and iterator are defined in this same profile.
    drain_row = pair('drop_in_place$LT$timers..Row$GT$', 'cd')
    tree_drop = symbol_name(drain_row[2][1][1])
    require('BTreeMap$LT$timers..User$C$timers..Value' in tree_drop, 'first tree type')
    drain_map = pair(small[0], 'cd')
    check(0x22fc4b0, drain_row,
          [alloc, (4, tree_drop, 0x2478910), alloc, (4, nxt[0], 0x2448aa0),
           (4, drain_map[0], 0x22fdf30), (4, '_Unwind_Resume', 0x63f0a50),
           (9, 'panic_in_cleanup', 0x64df4c0)])
    check(0x22fdf30, drain_map, [alloc, (4, nxt[0], 0x2448aa0)])
    navigate(0x2478910, pair(tree_drop, 'cd'), 1)
    for drain, path in zip((0x275fe30, 0x2760030), PATHS, strict=True):
        calls = refs(t, drain)
        require(calls[0x74] == path[0] and calls[0x10f] == calls[0x197] == 0x22fc4b0,
                'drain calls')
    # The key distinction has observable code generation effects on unwind.
    shared = build(tmp, 'shared', ('struct User(Addr);', 'type User = Addr;'))
    same_row = glue(tmp/'shared', 'drop_in_place$LT$timers..Row$GT$')
    require(len(same_row[1]) == 362 and all(shared[k][1] == src[k][1] for k in src),
            'same-key comparison')
    print('Aliasing the key types preserves timer text but gives a 362-byte row drop vs 264')
    for tag, edit in [('literal', ('advance(t, 60.)', 'advance(t, 61.)')),
                      ('budget', ('*s.count < *s.budget', '*s.count <= *s.budget'))]:
        trial = build(tmp, tag, edit)
        for tree, key in enumerate(('ring', 'ExtractIf')):
            data = trial[key][1]
            if tag == 'literal':
                require(data == src[key][1], '60 and 61 should use the same code')
                try:
                    bind(t, PATHS[0][2+tree], trial[key], destinations(tree, *PATHS[0][4:]))
                except ValueError as exc:
                    require('literal' in str(exc), exc)
                else:
                    raise ValueError('wrong seconds accepted')
                print(key, '61 rejected by f64 pool binding')
            else:
                skip = {r['offset']+i for r, _ in src[key][2]+trial[key][2] for i in range(4)}
                changed = [i for i, (x, y) in enumerate(zip(data, src[key][1]))
                           if i not in skip and x != y]
                require(changed, 'budget comparison')
                print(key, 'inclusive budget changes', len(changed), 'non-RELA bytes in common extent')
    return json.dumps(doc, indent=2, default=bytes.hex, sort_keys=True)+'\n'


def stable_names(raw):
    # Only compiler disambiguators can vary between checkout paths. Keep
    # distinct identities distinct, including repeated references.
    ids = {}
    pattern = r'(17h)[0-9a-f]{16}(?=E")|(anon\.)[0-9a-f]{32}(?=\.)|(\.llvm\.)[0-9]+(?=")'

    def index(m):
        prefix = m[1] or m[2] or m[3]
        return prefix + str(ids.setdefault(m[0], len(ids)))

    return re.sub(pattern, index, raw)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--target', type=Path, required=True)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    require(args.target.samefile('artifacts/node/115/hl-node'), 'only node #115')
    target = replay.Target()
    require(sha(target.data) == replay.SHA, 'target')
    print('RE-009 #3923 node #115', replay.SHA, 'capstone', replay.capstone.__version__,
          'pyelftools', replay.elftools.__version__)
    subprocess.run(['rustc', '+1.95.0', '-Vv'], check=True)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        log = io.StringIO()
        try:
            with contextlib.redirect_stdout(log):
                result = measure(target, Path(tmp))
        finally:
            print(re.sub(r'(lib(?:support|chrono)-)[a-f0-9]{16}\.rlib', r'\1<id>.rlib',
                         log.getvalue()), end='')
    path = HERE/'compiled.json'
    if args.write:
        path.write_text(result)
    require(stable_names(path.read_text()) == stable_names(result), 'compiled.json')
    print(path.name, 'stable names', sha(stable_names(result).encode()))
