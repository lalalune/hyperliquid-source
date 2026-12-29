"""RE-002 #3929. Resolve #115 call sites and trace timer exception exits."""
import csv
import hashlib
import importlib.util
import json
from collections import Counter
from pathlib import Path
import struct
import sys

import capstone as cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "elf_lsda", HERE.parent / "RE-002-node115-elf-relro-lsda/census.py")
lsda = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lsda)
require = lsda.require
POLL = {0x2a90a50, 0x2c7f360, 0x5a2f760}
RESUME = 0x63f0a50
PANIC = 0x1680cab
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def digest(b):
    return hashlib.sha256(b).hexdigest()


def disassemble(body, start):
    code = {i.address - start: i for i in MD.disasm(body, start)}
    require(sum(i.size for i in code.values()) == len(body), 'incomplete decode')
    return code


def rip(i):
    for op in i.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return i.address + i.size + op.mem.disp


def destination(i, relative):
    if i.operands[0].type == X86_OP_IMM:
        return 'direct', i.operands[0].imm
    p = rip(i)
    if p is None:
        return 'dynamic', i.op_str
    return hex(p), relative.get(p, 'external')


def predecessors(code):
    """Normal intraprocedural edges. No assumed targets for computed jumps."""
    incoming = {p: set() for p in code}
    for pc, i in code.items():
        fallthrough = pc + i.size
        if i.mnemonic not in ('jmp', 'ret', 'ud2', 'int3') and fallthrough in code:
            incoming[fallthrough].add(pc)
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            branch = i.operands[0].imm - code[0].address
            if branch in code:
                incoming[branch].add(pc)
    return incoming


def register_source(code, incoming, pc):
    """Require a single reaching load on decoded normal edges, including loops."""
    reg = code[pc].op_str
    aliases = {'rbp': ('rbp', 'ebp', 'bp', 'bpl'),
               **{r: (r, r+'d', r+'w', r+'b') for r in ('r13', 'r14', 'r15')}}
    require(reg in aliases, 'not a preserved register')
    todo, seen, writes = [pc], set(), set()
    while todo:
        current = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        if not incoming[current] and code[current].mnemonic.endswith("nop"):
            continue
        require(incoming[current], f'missing reaching definition {code[0].address:x} {pc:x} {current:x}')
        for prev in incoming[current]:
            i = code[prev]
            if any(i.reg_name(r) in aliases[reg] for r in i.regs_access()[1]):
                writes.add(prev)
            else:
                todo.append(prev)
    require(len(writes) == 1, 'ambiguous reaching definition')
    load, = writes
    i = code[load]
    require(i.mnemonic == 'mov' and i.op_str.startswith(reg+', qword ptr [rip')
            and rip(i) is not None, 'expected RIP load')
    return load, rip(i)


def sites_for(code, size, sites):
    edges = {}
    last = 0
    for start, n, pad, action, filters in sites:
        require(last <= start and n and start in code and
                (start+n == size or start+n in code), 'site boundary')
        require(not pad or pad in code, 'landing boundary')
        last = start+n
        for pc, i in code.items():
            if i.mnemonic != 'call' or not start <= pc < last:
                continue
            require(pc+i.size <= last, 'split call')
            edges[pc] = (pad, action, list(filters))
    return edges


def trace(code, pad, relative):
    """Walk a timer landing pad on normal returns of its cleanup callees."""
    seen, steps = set(), []
    pc = pad
    while True:
        require(pc in code and pc not in seen, 'invalid cleanup flow')
        seen.add(pc)
        i = code[pc]
        op = i.mnemonic
        require(op in ('jmp', 'mov', 'lea', 'call'), 'unexpected cleanup instruction')
        if op == 'jmp':
            require(i.operands[0].type == X86_OP_IMM, 'computed jump')
            target = i.operands[0].imm - code[0].address
            steps.append([pc, 'jump', target])
            pc = target
            continue
        if op == 'call':
            kind, target = destination(i, relative)
            require(isinstance(target, int), 'unresolved cleanup call')
            steps.append([pc, kind, target])
            if target in (PANIC, RESUME):
                return steps
        else:
            steps.append([pc, op, i.op_str])
        pc += i.size


def compare_poll(src, native, relocs, first_pad):
    """Locate initial divergence only. Neither body is shortened for credit."""
    source = disassemble(src, 0)
    target = disassemble(native, 0)
    fields = {}
    for off, i in source.items():
        if rip(i) is not None and i.disp_size == 4:
            fields[off+i.disp_offset] = (2, 9)
        elif i.mnemonic == 'call' and i.imm_size == 4:
            fields[off+i.imm_offset] = (4,)
    masks = set()
    for r in relocs:
        p = r['offset']
        require(r['kind'] in fields.get(p, ()) and src[p:p+4] == bytes(4)
                and p not in masks, 'invalid relocation')
        masks.update(range(p, p+4))
    first = next(n for n, (s, t) in enumerate(zip(src, native)) if n not in masks and s != t)
    require(first > first_pad and first_pad in source and first_pad in target, 'pre-pad drift')
    jump = next(p for p, i in source.items() if p <= first < p+i.size)
    require(jump in target and source[jump].mnemonic == target[jump].mnemonic == 'jmp',
            'expected changed jump')
    return dict(first_difference=first, branch=jump,
                source_destination=source[jump].operands[0].imm,
                target_destination=target[jump].operands[0].imm,
                preceding_fields=sorted(r['offset'] for r in relocs if r['offset'] < first),
                source_tail=[[p, i.mnemonic, i.op_str] for p, i in source.items() if p >= first_pad])


def replay():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == lsda.SHA, 'wrong #115')
    sections = {s['name']: s for s in lsda.sections(data)}
    fdes = {f['start']: f for f in lsda.eh_frame_records(data)[1]}

    def part(name):
        s = sections[name]
        return data[s['offset']:s['offset']+s['size']]

    def read(a, n, name='.text'):
        s = sections[name]
        p = a-s['address']
        require(0 <= p <= s['size']-n, 'section range')
        p += s['offset']
        return data[p:p+n]

    relative = {p: d for p, info, d in struct.iter_unpack('<QQq', part('.rela.dyn')) if info == 8}
    externals = {}
    for p, info, d in struct.iter_unpack('<QQq', part('.rela.dyn')):
        if info & 0xffffffff == 6 and d == 0:
            offset, = struct.unpack_from('<I', part('.dynsym'), 24*(info >> 32))
            externals[p] = part('.dynstr')[offset:].split(b'\0', 1)[0].decode()
    stub = next(MD.disasm(read(RESUME, 6, '.plt'), RESUME))
    require(stub.mnemonic == 'jmp' and stub.size == 6, 'PLT stub')
    symbol, = [info >> 32 for p, info, d in struct.iter_unpack('<QQq', part('.rela.plt'))
               if p == rip(stub) and info & 0xffffffff == 7 and d == 0]
    offset, = struct.unpack_from('<I', part('.dynsym'), 24*symbol)
    require(part('.dynstr')[offset:].split(b'\0', 1)[0] == b'_Unwind_Resume', 'resume symbol')
    panic = disassemble(read(PANIC, fdes[PANIC]['end']-PANIC), PANIC)
    require(relative[0x64df4c0] == PANIC and panic[4].mnemonic == 'lea'
            and panic[11].op_str == '0x24' and read(rip(panic[4]), 36, '.rodata')
            == b'panic in a destructor during cleanup', 'panic binding')
    area = sections['.gcc_except_table']
    require(area['offset'] == area['address'], 'LSDA mapping')
    limit = area['offset']+area['size']
    archive = json.loads((HERE.parent/'RE-012-node115-listen-bind/records.json').read_bytes())
    polls = {w['start']: w for w in archive['supporting'] if w['start'] in POLL}
    rows, timers = [], {}
    counts = Counter()
    with (HERE/'extents.tsv').open() as stream:
        extents = list(csv.DictReader(stream, delimiter='\t'))
    require(len({r['start'] for r in extents}) == len(extents) == 32, 'cohort')
    for row in extents:
        a, b = (int(row[k], 16) for k in ('start', 'end'))
        f = fdes[a]
        require(b == f['end'], 'FDE extent')
        body = read(a, b-a)
        code = disassemble(body, a)
        pos = f['lsda']
        sites = lsda.decode(data, pos, limit)[1] if pos else []
        edges = sites_for(code, b-a, sites)
        p, n = int(row['source_offset']), int(row['source_bytes'])
        src = bytes.fromhex((HERE.parent/row['source_path']).read_text(encoding="utf-8"))[p:p+n]
        require(len(src) == n != len(body) and digest(src) == row['source_sha256'], 'source extent')
        incoming = predecessors(code)
        for _, _, pad, action, filters in sites:
            if action:
                require(filters == (-1,) and code[pad].mnemonic == 'call'
                        and destination(code[pad], relative) == ('0x64df4c0', PANIC),
                        'action landing pad')
                counts['panic_sites'] += 1
        calls = []
        for pc, i in code.items():
            if i.mnemonic != 'call':
                continue
            kind, dest = destination(i, relative)
            if kind == 'dynamic' and i.operands[0].type == cs.x86_const.X86_OP_REG:
                load, slot = register_source(code, incoming, pc)
                kind, dest = [i.op_str, load, hex(slot)], externals[slot]
                counts['via_register'] += 1
            elif dest == 'external':
                dest = externals[int(kind, 16)]
            elif dest == RESUME:
                counts['resume'] += 1
            elif kind == 'dynamic':
                require(i.op_str == 'qword ptr [rax]', 'unknown indirect call')
                counts['unresolved'] += 1
            else:
                require(dest in fdes, 'call outside FDE inventory')
            if isinstance(dest, str) and kind != 'dynamic':
                counts[dest] += 1
            edge = edges.get(pc)
            category = ('absent' if edge is None else 'no_pad' if not edge[0]
                        else 'action' if edge[1] else 'cleanup')
            counts[category] += 1
            counts['resolved_fde'] += dest in fdes
            calls.append([pc, kind, dest, edge])
        pads = sorted({s[2] for s in sites if s[2]})
        counts.update(fdes=1, with_lsda=int(bool(pos)), sites=len(sites), pads=len(pads),
                      calls=len(calls), target_bytes=len(body), source_bytes=n)
        rows.append(dict(start=a, sha256=digest(body), lsda=pos, sites=sites, calls=calls))
        if a in POLL:
            old = polls[a]
            require(old['source_body_sha256'] == digest(src) and
                    old['target_body_sha256'] == digest(body), 'prior comparison')
            info = compare_poll(src, body, old['relocations'], pads[0])
            info['paths'] = {hex(pad): trace(code, pad, relative) for pad in pads}
            for pad, action, filters in edges.values():
                if pad:
                    terminal = info['paths'][hex(pad)][-1][2]
                    require((filters, terminal) in [([-1], PANIC), ([], RESUME)], 'filter exit')
            timers[hex(a)] = info
    return dict(target_sha256=lsda.SHA, totals=dict(counts), timers=timers, records=rows)


if __name__ == '__main__':
    result = replay()
    path = HERE/'records.json'
    if sys.argv[1:] == ['--write']:
        path.write_text(json.dumps(result, separators=(',', ':'))+'\n', encoding="utf-8")
    require(json.dumps(result, separators=(',', ':'))+'\n' == path.read_text(encoding="utf-8"), 'record drift')
    print(HERE.name, lsda.SHA, cs.__version__, result['totals'])
    for a, record in result['timers'].items():
        print(a, 'first difference', hex(record['first_difference']), 'pads', len(record['paths']))
