"""Resolve the 140 Storage operands into guard paths and typed call arguments."""
import csv
from collections import defaultdict

from machine import (BASE, STATE, LOC, SLOT, VTABLE, X86_OP_IMM, X86_OP_MEM, X86_OP_REG,
                     after, check, code, digest, extent, landing, predecessors, reg, rip, stack, target, text)

PIN = '6a3f4d1fa4dcca813df395c2a8c600276652cd4c456aa5faac48c6de965a1608'


def inputs(path):
    check(digest(path.read_bytes()) == PIN, 'Storage cell list')
    out = defaultdict(dict)
    for r in csv.DictReader(path.read_text().splitlines(), delimiter='\t'):
        if int(r['object'], 16) != BASE:
            continue
        fn, pc = int(r['start'], 16), int(r['pc'], 16)
        check(pc not in out[fn], 'duplicate reference')
        out[fn][pc] = (r['instruction'], int(r['field'], 16), int(r['offset']))
    check(len(out) == 25 and sum(map(len, out.values())) == 140, 'Storage inventory')
    return out


def guards(fn, load):
    """Identify both successors of the test consuming this state word."""
    dst = reg(load)
    check(dst in ('eax', 'ecx') and load.operands[1].size == 4, 'u32 state')
    p = after(load)
    tests = [p]
    if dst == 'ecx':
        check(text(fn[p]) == 'test al, al', 'split condition')
        split = fn[after(fn[p])]
        check(split.mnemonic == 'je', 'two ECX paths')
        tests = [after(split), target(split)]
    for p in tests:
        test = fn[p]
        check(text(test) == f'test {dst}, {dst}', 'non-zero test')
        j = fn[after(test)]
        if j.mnemonic == 'mov':  # preserves flags
            j = fn[after(j)]
        check(j.mnemonic in ('je', 'jne'), 'ready branch')
        hot, cold = (after(j), target(j)) if j.mnemonic == 'jne' else (target(j), after(j))
        check(hot in fn and cold in fn and cold != hot, 'local state successors')
        yield dict(load=hex(load.address), test=hex(test.address), branch=hex(j.address),
                   condition=j.mnemonic, ready=hex(hot), slow=hex(cold))


def carried(fn, pred, p, register):
    """Backward must-definition for five precomputed stack addresses."""
    check(register in ('r13', 'r15', 'rbx'), 'expected SysV callee-saved register')
    todo, seen, defs = [p], set(), set()
    alias = {'r13': {'r13', 'r13d', 'r13w', 'r13b'}, 'r15': {'r15', 'r15d', 'r15w', 'r15b'},
             'rbx': {'rbx', 'ebx', 'bx', 'bl', 'bh'}}[register]
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        check(pred[pc] and pc != min(fn), 'entry reached before stack definition')
        for prev in pred[pc]:
            i = fn[prev]
            if i.mnemonic == 'call':  # SysV restores RSP and the three registers above
                todo.append(prev)
                continue
            written = {i.reg_name(r) for r in i.regs_access()[1]}
            check(not written & {'rsp', 'esp', 'sp', 'spl'}, 'stack moved before capture')
            if written & alias:
                check(i.mnemonic == 'lea' and reg(i) == register, 'carried slot changed')
                defs.add((prev, stack(i.operands[1])))
            else:
                todo.append(prev)
    check(len(defs) == 1, 'unresolved reaching definition')
    return next(iter(defs))


def capture(fn, pred, cold, expected, capacity):
    """Track address formation, two stack slots, five SysV arguments and any saved register."""
    base, vtable, location, slot = expected
    p, values, slots, carried_by = cold, {'rsp': ('stack', 0)}, {}, []
    labels = {}
    for _ in range(14):
        i = fn[p]
        p = after(i)
        if i.mnemonic == 'call':
            check(rip(i) == slot and i.operands[0].size == 8, 'indirect Once call')
            break
        check(i.mnemonic in ('lea', 'mov'), f'{i.address:#x} unsupported setup instruction')
        dst, src = i.operands
        if i.mnemonic == 'lea':
            dest = reg(i)
            if rip(i) is not None:
                values[dest] = rip(i)
                labels[rip(i)] = i.address
            else:
                values[dest] = ('stack', stack(src))
            continue
        if dst.type == X86_OP_MEM:
            at = stack(dst)
            source = reg(i, 1)
            if source not in values:
                where, off = carried(fn, pred, i.address, source)
                carried_by.append(f'{source}@{where:#x}')
                values[source] = ('stack', off)
            check(dst.size == src.size == 8 and at % 8 == 0 and 0 <= at <= capacity - 8, 'slot range')
            check(at not in slots, 'aliased capture slots')
            slots[at] = values[source]
        elif src.type == X86_OP_IMM:
            check(reg(i) == 'esi', 'unexpected setup constant')
            values['rsi'] = src.imm
        else:
            check(src.type == X86_OP_REG, 'setup move')
            source = reg(i, 1)
            values[reg(i)] = values.get(source, ('incoming', source))
    else:
        raise ValueError('no Once call')
    check((values['rdi'], values['rsi'], values['rcx'], values['r8']) ==
          (base + 24, 1, vtable, location), 'Once::call_once_force arguments')
    kind, outer = values['rdx']
    check(kind == 'stack' and len(slots) == 2 and outer in slots, 'receiver')
    kind, inner = slots[outer]
    check(kind == 'stack' and slots[inner] == base, 'option payload')
    return i, values, dict(cell=hex(labels[base]), state=hex(labels[base + 24]),
                           receiver=hex(outer), option=hex(inner), carried=','.join(carried_by) or '-',
                           call=hex(i.address))


def continuation(fn, p, hot, values):
    i = fn[p]
    if i.mnemonic == 'mov':
        src, dst = reg(i, 1), reg(i)
        check(src in ('rbx', 'r15') and values.get(src) == ('incoming', dst), 'saved argument')
        i = fn[after(i)]
    if i.mnemonic == 'jmp':
        check(target(i) == hot, 'cold edge must rejoin its ready edge')
        return 'direct'
    check(text(i) == text(fn[hot]) == 'cmp bpl, 0x14', 'duplicate predicate on preserved BPL')
    a, b = fn[after(fn[hot])], fn[after(i)]
    check((a.mnemonic, b.mnemonic) == ('ja', 'jbe') and (target(a), after(a)) == (after(b), target(b)),
          'duplicate predicate successors')
    return f'bpl<=20:{after(a):#x},else:{target(a):#x}'


def one(img, start, scope):
    fn = code(img, start)
    pred = predecessors(fn)
    frame = sum(i.operands[1].imm for i in fn.values() if i.mnemonic == 'sub' and i.op_str.startswith('rsp, '))
    direct = {p: (i.mnemonic, p - start + i.disp_offset, rip(i) - BASE)
              for p, i in fn.items() if rip(i) is not None and BASE <= rip(i) < BASE + 32}
    check(direct == scope, f'{start:#x} RIP-relative cell operands')
    records, paths = {}, []
    for addr, (op, _, offset) in sorted(scope.items()):
        if op != 'mov':
            continue
        check(offset == 24, 'only ready-word loads')
        for edge in guards(fn, fn[addr]):
            slow, hot = int(edge['slow'], 16), int(edge['ready'], 16)
            call, values, record = capture(fn, pred, slow, (BASE, VTABLE, LOC, SLOT), frame)
            path = continuation(fn, after(call), hot, values)
            record.update(ready=hex(hot), rejoin=path, unwind=landing(img, start, call))
            check(records.setdefault(slow, record) == record, 'inconsistent merged path')
            paths.append(dict(start=hex(start), **edge, call=record['call']))
    loads = {int(p['load'], 16) for p in paths}
    ce = {int(r['cell'], 16) for r in records.values()}
    st = {int(r['state'], 16) for r in records.values()}
    check(len(ce) == len(st) == len(records) and loads | ce | st == set(scope), 'incomplete binding')
    calls = [dict(start=hex(start), slow=hex(p), **r) for p, r in sorted(records.items())]
    summary = dict(start=hex(start), end=hex(start + extent(img, start)), instructions=len(fn),
                   fields=len(scope), loads=len(loads), branches=len(paths), calls=len(calls))
    return summary, paths, calls


def collect(img, scope):
    check(not any(k == 8 and BASE <= a < BASE + 32 for k, a, _ in img.dynamic.values()),
          'additional direct relocated pointer into cell')
    functions, paths, calls = [], [], []
    for start, rows in sorted(scope.items()):
        f, p, c = one(img, start, rows)
        functions.append(f)
        paths.extend(p)
        calls.extend(c)
    check((len(paths), len(calls), len({c['call'] for c in calls})) == (51, 45, 45), 'path counts')
    return functions, paths, calls


def separate(img, scope, calls):
    """Exclude other Once invocations in the same FDEs by tracking the actual object."""
    from elf_records import location
    from machine import INIT, MUT, ONCE, SHIM, relative
    from source import GETTER

    home, pointer = 0x64f06c0, 0x64e0918
    check(relative(img, pointer) == home and relative(img, home) == 0x17785f0, 'GLOBAL_HOME binding')
    check(len([a for a, entry in img.dynamic.items() if entry == (8, INIT, '')]) == 1,
          'initializer pointer multiplicity')
    selected = {int(r['call'], 16) for r in calls}
    others, found, computed = [], set(), 0
    for a in sorted(scope):
        fn = code(img, a)
        for p, i in fn.items():
            if i.mnemonic in ('jmp', 'call'):
                if i.operands[0].type == X86_OP_IMM:
                    dest = target(i)
                elif rip(i) is not None:
                    k, addr, _ = img.dynamic.get(rip(i), (None, None, None))
                    dest = addr if k == 8 else None
                else:
                    computed += 1
                    continue
                check(dest not in (GETTER, INIT, MUT, SHIM), 'unexpected statically resolved target')
                if dest == ONCE:
                    check(rip(i) == SLOT and i.mnemonic == 'call', 'unexpected Once edge')
                    found.add(p)
            if rip(i) != pointer:
                continue
            check(i.mnemonic == 'mov' and reg(i) == 'r14', 'other Once pointer')
            load = fn[after(i)]
            test = fn[after(load)]
            jump = fn[after(test)]
            check(text(load) == 'mov eax, dword ptr [r14 + 0x50]' and text(test) == 'test eax, eax' and
                  jump.mnemonic == 'jne', 'other state word')
            arm = []
            pc = target(jump)
            for _ in range(10):
                arm.append(fn[pc])
                pc = after(fn[pc])
            check(arm[0].mnemonic == 'mov' and reg(arm[0], 1) == 'r14' and
                  arm[1].mnemonic == 'lea' and reg(arm[1]) == 'rax' and
                  stack(arm[0].operands[0]) == stack(arm[1].operands[1]), 'home inner slot')
            check(arm[2].mnemonic == 'mov' and reg(arm[2], 1) == 'rax' and
                  arm[6].mnemonic == 'lea' and reg(arm[6]) == 'rdx' and
                  stack(arm[2].operands[0]) == stack(arm[6].operands[1]), 'home outer slot')
            table, loc = rip(arm[4]), rip(arm[5])
            check(text(arm[3]) == 'lea rdi, [r14 + 0x50]' and reg(arm[4]) == 'rcx' and reg(arm[5]) == 'r8' and
                  text(arm[7]) == 'mov esi, 1' and rip(arm[8]) == SLOT and target(arm[9]) == after(jump),
                  'other force call')
            check(table in (0x6411220, 0x6408970) and location(img, loc) == location(img, LOC) and
                  relative(img, table + 32) != MUT, 'other LazyLock')
            others.append(dict(start=hex(a), pointer_load=hex(p), state_test=hex(load.address),
                               call=hex(arm[8].address), table=hex(table), method=hex(relative(img, table + 32))))
    excluded = {int(r['call'], 16) for r in others}
    check(len(excluded) == 7 and len(found) == 52 and found == selected | excluded, 'Once partition')
    print('PASS 52 direct Once sites = 45 ARGUMENTS + 7 GLOBAL_HOME. Unresolved register/base edges', computed)
    return others
