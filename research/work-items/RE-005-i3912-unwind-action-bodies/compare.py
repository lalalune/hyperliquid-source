"""Static #115 Action Wire unwind replay. Only the frozen address list is in scope."""
import argparse
from collections import Counter, defaultdict
import csv
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import zlib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uw  # noqa: E402

BASE = '7f21f18d2f99514a8d8d5c84635931ecb883bada'
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CLEANUP = 0x64df4c0
PERSONALITY = 0x64efa28
RESUME = 0x63f0a50
require = uw.require


def digest(b):
    return sha256(b).hexdigest()


def scope():
    """Bind the historical set without depending on current ownership, labels or shard names."""
    rows = {}
    for name, count, expected in (
        ('scope.tsv', 4504, '95f4dd3092215d70d3f00d152e9c426cf3dc3264974897d63de7e39b168a0109'),
        ('extra.tsv', 2, 'fa0f2994b96821dc25b701b246ad2206974337f5fd386cb3c5f343de64c88ec1'),
    ):
        data = (HERE / name).read_bytes()
        require(digest(data) == expected, name)
        found = list(csv.DictReader(data.decode().splitlines(), delimiter='\t'))
        require(len(found) == count, 'scope row count')
        for row in found:
            start = int(row['start'], 16)
            require(start not in rows, 'duplicate scope start')
            rows[start] = dict(row, extra=name == 'extra.tsv', n=int(row['end'], 16) - start)
    return rows


def switches():
    data = (HERE / 'tables.tsv').read_bytes()
    require(digest(data) == 'b77566585119749a759b1442d0836d2304a762422e88da347565fafe36b629ea', 'table ledger')
    rows = [line.split() for line in data.decode().splitlines()]
    out = {int(va, 16): (int(tab, 16), int(count)) for va, tab, count in rows}
    require(len(rows) == len(out) == 34, 'Action table set')
    return out


def read(t, name, va, n):
    off = t._offset(name, va)
    sec = t.secs[name]
    require(0 <= n <= sec['offset'] + sec['size'] - off, 'section bounds')
    return t.data[off:off+n]


def u32(b, at):
    return struct.unpack_from('<I', b, at)[0]


def rel(b, at):
    return struct.unpack_from('<i', b, at)[0]


def cfi(tail, ins, size):
    """Decode the observed FDE bytecodes under the two #115 Action CIEs.

    Only the RSP+offset rule changes here. Save locations use the CIE's
    -8 factor. A new basic block after a terminator need not have the
    preceding block's CFA. Outgoing arguments are removed on the edge
    to the cleanup block, using DW_CFA_GNU_args_size.
    """
    from iced_x86 import FlowControl as Flow, Mnemonic as M, Register as R, OpKind
    reg = {3: R.RBX, 6: R.RBP, 12: R.R12, 13: R.R13, 14: R.R14, 15: R.R15}
    p = 1 + tail[0]
    pc, cfa, args = 0, 8, 0
    rules, saves, stats = {0: (8, 0)}, defaultdict(list), Counter()
    while p < len(tail):
        op = tail[p]
        p += 1
        if op == 0:
            continue
        if op in (2, 3) or 0x40 <= op < 0x80:
            if op < 4:
                width = op - 1
                require(p + width <= len(tail), 'truncated PC delta')
                pc += int.from_bytes(tail[p:p+width], 'little')
                p += width
            else:
                pc += op - 0x40
            require(pc in ins or pc == size, 'CFI PC between instructions')
            stats['changes'] += 1
        elif op in (14, 46) or 0x80 <= op < 0xc0:
            n, p = uw.uleb(tail, p, len(tail))
            if op == 14:
                cfa = n
                require(cfa >= 8 and not cfa % 8, 'rsp CFA')
            elif op == 46:
                args = n
                stats['args_size'] += 1
            else:
                require(op-128 in reg, 'unrecognized saved register')
                saves[pc].append((reg[op-128], 8*n))
        else:
            require(op >= 0xc0 and op-192 in reg, 'unknown Action CFA opcode')
            stats['restore'] += 1
        rules[pc] = cfa, args
    state, pushed = {}, set()
    for pc, i in ins.items():
        if pc in rules:
            cfa, args = rules[pc]
        state[pc] = cfa, args
        for pair in saves.get(pc, ()):
            require(pair in pushed, 'saved location lacks preceding register push')
            stats['saves'] += 1
        if i.mnemonic == M.PUSH:
            pushed.add((i.op0_register, cfa+8))
    after_return = False
    for pc, i in ins.items():
        cfa, args = state[pc]
        change = -i.stack_pointer_increment if i.mnemonic in (M.PUSH, M.POP) else 0
        if i.op0_register == R.RSP and i.mnemonic == M.LEA:
            require(i.memory_base == R.RSP and i.memory_index == R.NONE, 'stack LEA')
            change = -i.memory_displacement
        elif i.op0_register == R.RSP and i.mnemonic not in (M.CMP, M.TEST):
            require(i.mnemonic in (M.ADD, M.SUB) and
                    i.op1_kind in (OpKind.IMMEDIATE8TO64, OpKind.IMMEDIATE32TO64), f'unexpected rsp update at {i.ip:x} {i}')
            change = i.immediate(1) * (1 if i.mnemonic == M.SUB else -1)
        if i.flow_control == Flow.RETURN:
            require(cfa == 8, 'return with unbalanced CFA')
            stats['returns'] += 1
            after_return = True
            continue
        if after_return and i.mnemonic == M.NOP:
            stats['post_return_nops'] += 1
            continue
        after_return = False
        if i.flow_control in (Flow.UNCONDITIONAL_BRANCH, Flow.CONDITIONAL_BRANCH):
            dest = i.near_branch_target - ins[0].ip
            if 0 <= dest < size:
                require(dest in state and state[dest][0] == cfa, 'branch CFA')
                stats['local_branches'] += 1
            else:
                require(cfa == 8, 'tail branch with unbalanced CFA')
        if i.flow_control in (Flow.UNCONDITIONAL_BRANCH, Flow.INDIRECT_BRANCH, Flow.EXCEPTION):
            continue
        if pc+i.len < size:
            require(state[pc+i.len][0] == cfa+change, f'fallthrough CFA at {i.ip:x}')
            stats['fallthrough'] += 1
            if change:
                stats['stack_adjustments'] += 1
    return state, stats


def placed(t, native, src):
    """Recreate the linked records from unlinked bytes and the known #115 coordinates."""
    cie, fde, table = (bytes.fromhex(src[k]) for k in ('cie', 'fde', 'lsda'))
    ca, fa = native['cie_va'], native['fde']
    require(len(cie) == 4 + u32(cie, 0) and not u32(cie, 4), 'CIE header')
    require(len(fde) == 4 + u32(fde, 0) and u32(fde, 4) == src['back'], 'FDE header')
    require(fde[8:12] == bytes(4), 'ET_REL initial_location')
    ci = bytearray(cie)
    fe = bytearray(fde)
    has_table = bool(table)
    require(fde[16] == (4 if has_table else 0), 'FDE augmentation size')
    if has_table:
        require(cie[9:14] == b'zPLR\0' and cie[18:25] == b'\x9b'+bytes(4)+b'\x1b\x1b', 'CIE zPLR')
        require(not any(fde[17:21]), 'ET_REL LSDA')
        struct.pack_into('<i', ci, 19, PERSONALITY - ca - 19)
        if native['lsda_va'] is not None:
            struct.pack_into('<i', fe, 17, native['lsda_va'] - fa - 17)
    else:
        require(cie[9:12] == b'zR\0', 'CIE zR')
    struct.pack_into('<Ii', fe, 4, fa + 4 - ca, native['start'] - fa - 8)
    raw = t._record_bytes(fa)
    cfa = fde[16:]
    statuses = []
    if ci != t._record_bytes(ca):
        statuses.append('cie')
    if fe[12:16] != raw[12:16]:
        statuses.append('range')
    if fe[4:12] != raw[4:12] or fe[16:17+fde[16]] != raw[16:17+raw[16]]:
        statuses.append('references')
    if fe[17+fde[16]:] != raw[17+raw[16]:]:
        if uw.trimmed(cfa) == uw.trimmed(native['cfa']) and abs(len(fe) - len(raw)) == 4:
            statuses.append('padding')
        else:
            statuses.append('cfa')
    want = native['lsda'] or b''
    padded = read(t, '.gcc_except_table', native['lsda_va'], (len(want)+3) & ~3) if want else b''
    if table != padded:
        statuses.append('lsda')
    if not statuses:
        require(fe == raw and ci == t._record_bytes(ca), 'full placed records')
    return '+'.join(statuses) or 'equal', bytes(ci), bytes(fe), padded


def target(t, plan):
    """Validate each raw body, FDE/CIE/LSDA pointer and the independently indexed .eh_frame_hdr pair."""
    require(digest(t.data) == NODE, 'wrong node')
    order = {a: i for i, a in enumerate(sorted(t.fdes))}
    h = t.secs['.eh_frame_hdr']['address']
    expected = struct.pack('<4BiI', 1, 27, 3, 59, t.secs['.eh_frame']['address'] - h - 4, len(order))
    require(read(t, '.eh_frame_hdr', h, 12) == expected, 'unwind header')
    require(t.slots.get(CLEANUP) == '0x1680cab' and t.slots.get(PERSONALITY) == 'rust_eh_personality',
            'cleanup or personality slot')
    check_import(t)
    spans, tables = set(), switches()
    for a, r in plan.items():
        n = r['n']
        f = t.frame(a)
        require(n == f['range'] and a == f['start'], f'FDE range at {a:x}')
        code = read(t, '.text', a, n)
        require(digest(code) == r['target_sha256'], f'wrong body at {a:x}')
        entry = h + 12 + 8*order[a]
        require(read(t, '.eh_frame_hdr', entry, 8) == struct.pack('<ii', a-h, f['fde']-h), 'FDE index')
        raw = t._record_bytes(f['fde'])
        require(f['fde']+4-u32(raw, 4) == f['cie_va'] and f['fde']+8+rel(raw, 8) == a,
                'target CIE or FDE reference')
        c = t.cies[f['cie_va']]
        if f['lsda'] is None:
            require(c['augmentation'] == 'zR' and f['cie_va'] == 0xca6ed8 and raw[16] == 0,
                    'target FDE without LSDA')
        else:
            require(c['augmentation'] == 'zPLR' and f['cie_va'] == 0x103d604 and
                    c['personality_slot'] == PERSONALITY and raw[16] == 4 and
                    f['fde']+17+rel(raw, 17) == f['lsda_va'], 'target LSDA reference')
            require(f['lsda_va'] not in spans and not f['lsda_va'] % 4, 'shared or unaligned LSDA')
            spans.add(f['lsda_va'])
            require(not f['types'] and f['filters'] in ({}, {1: (-1,)}), 'unexpected LSDA filters')
        r.update(code=code, frame=f, hdr=entry, switch=tables.get(a))
    require(set(tables) <= set(plan), 'unknown dispatch table owner')


def check_import(t):
    """The node uses a PLT call for _Unwind_Resume and a GOT call for panic_in_cleanup."""
    stub = read(t, '.plt', RESUME, 16)
    require(stub[:2] == b'\xff\x25' and stub[6] == 0x68 and stub[11] == 0xe9 and
            RESUME+16+rel(stub, 12) == t.secs['.plt']['address'], 'resume PLT')
    slot = RESUME + 6 + rel(stub, 2)
    entry = t.secs['.rela.plt']['address'] + u32(stub, 7)*24
    loc, info, addend = struct.unpack('<QQq', read(t, '.rela.plt', entry, 24))
    symbols = list(t._symtab('.dynsym', '.dynstr'))
    require(loc == slot == 0x64ee178 and info & 0xffffffff == 7 and not addend and
            symbols[info >> 32] == ('_Unwind_Resume', 2, 0), 'resume JUMP_SLOT')


def cleanups(r, ins, counts):
    """Follow ordinary intraprocedural edges from every non-filter pad.

    Take both arms of conditional branches, treating other calls as returning.
    Nested exceptions are separate LSDA rows. This checks graph reachability,
    not termination or the semantics of a destructor.
    """
    from iced_x86 import FlowControl as Flow
    f = r['frame']
    a = f['start']
    roots = {pad for _, _, pad, action in f['sites'] or () if pad and not action}
    graph = defaultdict(set)
    visited, tails = set(), set()
    todo = list(roots)
    while todo:
        pos = todo.pop()
        if pos in visited:
            continue
        visited.add(pos)
        require(pos in ins, 'cleanup leaves FDE before resume')
        i = ins[pos]
        if i.is_call_near and i.near_branch_target == RESUME:
            tails.add(pos)
            continue
        require(i.flow_control in (Flow.NEXT, Flow.CALL, Flow.INDIRECT_CALL,
                                   Flow.UNCONDITIONAL_BRANCH, Flow.CONDITIONAL_BRANCH),
                'unexpected exit from cleanup')
        require(not i.is_ip_rel_memory_operand or i.ip_rel_memory_address != CLEANUP,
                'non-filter path entered cleanup abort')
        if i.flow_control in (Flow.UNCONDITIONAL_BRANCH, Flow.CONDITIONAL_BRANCH):
            where = i.near_branch_target - a
            todo.append(where)
            graph[where].add(pos)
        if i.flow_control != Flow.UNCONDITIONAL_BRANCH:
            todo.append(pos+i.len)
            graph[pos+i.len].add(pos)
    can_resume, todo = set(), list(tails)
    while todo:
        pos = todo.pop()
        if pos not in can_resume:
            can_resume.add(pos)
            todo.extend(graph[pos])
    require(visited == can_resume, 'cleanup block cannot reach resume')
    counts['cleanup_entries'] = len(roots)
    counts['cleanup_instructions'] = len(visited)
    counts['resume_calls'] = len(tails)
    aborts = {y for _, _, y, z in f['sites'] or () if z}
    counts['cleanup_abort_calls'] = len(aborts)
    links = {pos+ins[pos].len-4: RESUME for pos in tails}
    links.update({pos+ins[pos].len-4: CLEANUP for pos in aborts})
    return links


def check_links(expected, fields, links):
    """Require the object's own symbols at all unwind exits."""
    actual = {}
    for at, kind, name, addend in links:
        require(at not in actual and addend == -4 and (at, kind) in fields, 'cleanup RELA')
        if name == '_Unwind_Resume':
            require(kind == 4, 'resume PLT32')
            actual[at] = RESUME
        else:
            require(kind == 9 and name == '_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup', 'cleanup GOTPCREL')
            actual[at] = CLEANUP
    require(actual == expected, 'unwind exit referents')



def calls(r, t):
    """Cross-check CFI row PCs, LSDA ranges and exceptional entries on x86-64 instructions."""
    from iced_x86 import Decoder, FlowControl, Mnemonic
    f, n, code = r['frame'], r['n'], r['code']
    a = f['start']
    ins = {}
    call = []
    operands = {}
    dec = Decoder(64, code, ip=a)
    for i in dec:
        require(not i.is_invalid, f'invalid instruction at {i.ip:x}')
        off = i.ip - a
        ins[off] = i
        if i.flow_control in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
            call.append(off)
        fields = dec.get_constant_offsets(i)
        if fields.displacement_size == 4 and i.is_ip_rel_memory_operand:
            operands[off + fields.displacement_offset] = i.ip_rel_memory_address
        if fields.immediate_size == 4 and (i.is_call_near or i.is_jmp_short_or_near or i.is_jcc_short_or_near):
            operands[off + fields.immediate_offset] = i.near_branch_target
    state, counts = cfi(f['cfa'], ins, n)
    end = 0
    for x, length, y, action in f['sites'] or ():
        require(end <= x and length > 0 and x in ins and
                (x+length in ins or x+length == n) and y in ins, f'LSDA span at {a:x}')
        end = x + length
        if not y:
            require(not action, 'filter without landing pad')
            counts['no_pad'] += 1
            continue
        protected = 0
        for pos in call:
            if x <= pos < end:
                cfa, args = state[pos]
                require(cfa - args == state[y][0], f'landing-pad CFA at {a+pos:x}')
                protected += 1
        require(protected > 0, f'landing pad without call at {a:x}')
        counts['protected_calls'] += protected
        counts['cleanup' if not action else 'filter'] += 1
        if action:
            i = ins[y]
            require(action == 1 and i.mnemonic == Mnemonic.CALL and i.is_ip_rel_memory_operand and
                    i.ip_rel_memory_address == CLEANUP, 'filtered edge misses panic_in_cleanup')
    if r['switch']:
        q, distinct = r['switch']
        at, = [off for off, target_va in operands.items() if target_va == q]
        raw = read(t, '.rodata', q, 92*4)
        rows = [q + word - a for word in struct.unpack('<92i', raw)]
        require(len(set(rows)) == distinct and set(rows) <= set(ins), '92-arm dispatch target')
        r['jump'] = at, rows
    r['exits'] = cleanups(r, ins, counts)
    require(all(operands.get(k) == v for k, v in r['exits'].items()), 'unwind exit operand')
    return operands, counts



def blank(data, rels):
    b = bytearray(data)
    end = 0
    for at, kind in rels:
        require(kind in (2, 4, 9) and end <= at <= len(data)-4, 'x86-64 code RELA')
        b[at:at+4] = bytes(4)
        end = at + 4
    return bytes(b)


def object_frame(o, i, off):
    """Retain ET_REL records as emitted. Check relocations including the indirect personality slot."""
    f = o.frame(i, off)
    if not f:
        return None
    sec, start, end, (cie, parsed), origin = o._sites[i, off]
    fr = o.section(sec)[start:end]
    rels = o.relocations(sec)
    require(o.place(rels[start+8]) == (i, off), 'compiled initial_location')
    expected = {start+8}
    table = b''
    if parsed['augmentation'] == 'zPLR':
        expected.add(start+17)
        require(f['personality'] == 'rust_eh_personality', 'personality name')
        kind, sym, addend = rels[origin+19]
        require(kind == 2 and addend == 0 and o.symbol(sym) == 'DW.ref.rust_eh_personality',
                'DW.ref personality')
        slot, value = o.place(rels[origin+19])
        require(o.section(slot)[value:value+8] == bytes(8), 'DW.ref initializer')
        kind, sym, addend = o.relocations(slot)[value]
        require((kind, addend, o.symbol(sym)) == (1, 0, 'rust_eh_personality'), 'DW.ref R_X86_64_64')
        s, at = o.place(rels[start+17])
        require(o.section_name(s).startswith('.gcc_except_table') and not o.relocations(s),
                'compiled LSDA section')
        size = len(f['lsda'])
        table = o.section(s)[at:at+((size+3) & ~3)]
        require(len(table) % 4 == 0 and table[:size] == f['lsda'] and not any(table[size:]),
                'compiled LSDA size or padding')
        require(not f['types'], 'unexpected Action type entries')
    else:
        require(parsed['augmentation'] == 'zR' and not f['lsda'], 'expected zR without LSDA')
    require({k for k in rels if start <= k < end} == expected, 'unexpected FDE relocation')
    return dict(cie=cie.hex(), fde=fr.hex(), back=start+4-origin, lsda=table.hex())


def table_offsets(o, i, off, field):
    kind, sym, add = o.relocations(i)[off+field]
    require(kind == 2, 'dispatch PC32')
    s, base = o.place((kind, sym, add+4))
    require(o.section_name(s).startswith('.rodata') and o.section(s)[base:base+368] == bytes(368),
            '92-entry data extent')
    rels = o.relocations(s)
    require(base+368 == len(o.section(s)) or base+368 not in rels, 'longer switch')
    offsets = []
    for j in range(92):
        target, at = o.place(rels[base+4*j])
        require(target == i, 'switch entry references a different text section')
        offsets.append(at - off - 4*j)
    return offsets


def objects(folder):
    paths = sorted(folder.rglob('*.o'))
    seen = set()
    for path in paths:
        if 'release' in path.parts and path.parent.name != 'deps':
            continue
        with path.open('rb') as f:
            if f.read(4) != b'\x7fELF':
                continue
            f.seek(0)
            blob = f.read()
        sha = digest(blob)
        if sha in seen:
            continue
        seen.add(sha)
        yield str(path.relative_to(folder)), sha, uw.Object(blob)


def compare_build(t, plan, folder):
    """Search for complete compiled STT_FUNC and FDE pairs using only the object's own RELA fields."""
    by_size = defaultdict(list)
    for a, r in plan.items():
        by_size[r['n']].append(a)
    tables = {a for a, r in plan.items() if r['switch']}

    @lru_cache(maxsize=4000)
    def index(size, fields):
        found = defaultdict(list)
        for a in by_size[size]:
            found[blank(plan[a]['code'], fields)].append(a)
        return found

    picks, cache, errors = {}, {}, {}
    scanned = bound = 0
    for path, obj_sha, o in objects(folder):
        scanned += 1
        for names, sec, off, n in o.functions():
            if n not in by_size:
                continue
            rels = tuple(sorted((at-off, k) for at, (k, _, _) in o.relocations(sec).items()
                                if off <= at < off+n))
            if any(k not in (2, 4, 9) for _, k in rels):
                continue
            body = o.section(sec)[off:off+n]
            if len(body) != n:
                raise ValueError('short symbol')
            hits = index(n, rels).get(blank(body, rels))
            if not hits:
                continue
            src = object_frame(o, sec, off)
            body_sha = digest(body)
            for a in hits:
                r = plan[a]
                if not src:
                    errors.setdefault((a, 'no-fde'), (path, names[0], None))
                    continue
                status = placed(t, r['frame'], src)[0]
                if status != 'equal':
                    issue = dict(src, body=body.hex(), fields=rels, obj=obj_sha)
                    errors.setdefault((a, status), (path, names[0], issue))
                # An unplaced code digest binds an unplaced registration or its archived predecessor.
                tier = 0 if body_sha == r['source_sha256'] else 1 if body_sha == r['prior_sha256'] else 2
                rank = (status not in ('equal', 'padding'), status != 'equal', tier)
                if a in picks and rank >= picks[a][0]:
                    continue
                if a not in cache:
                    cache[a] = calls(r, t)[0]
                require(all(k in cache[a] for k, _ in rels), f'RELA misses instruction at {a:x}')
                links = []
                for k in sorted(r['exits']):
                    ty, sym, add = o.relocations(sec)[off+k]
                    links.append([k, ty, o.symbol(sym), add])
                check_links(r['exits'], set(rels), links)
                result = dict(src, body=body.hex(), fields=rels, exits=links, obj=obj_sha, name=names[0],
                              path=path, job=folder.name)
                if a in tables:
                    field, expected = r['jump']
                    result['switch'] = table_offsets(o, sec, off, field)
                    require(result['switch'] == expected, f'92-arm mismatch {a:x}')
                bound += 1
                picks[a] = rank, result
    require(scanned > 0 and bound > 0, 'no matching Rust objects: ' + folder.name)
    disagree = [[a, status, folder.name, *v] for (a, status), v in sorted(errors.items())]
    print(folder.name, scanned, 'objects', len(picks), 'code hits', len(disagree), 'different records', flush=True)
    return {a: row for a, (_, row) in picks.items()}, disagree


def canonical(data):
    return json.dumps(data, separators=(',', ':'), sort_keys=True).encode()


def pack(data):
    return zlib.compress(canonical(data), 9)


def unpack(data):
    return json.loads(zlib.decompress(data))


def assess(t, plan, candidates, failures):
    """Retain the best qualified candidate without losing contrary CFI/LSDA observations."""
    chosen = {}
    for group in candidates:
        for key, src in group.items():
            a = int(key)
            row = plan[a]
            status = placed(t, row['frame'], src)[0]
            h = digest(bytes.fromhex(src['body']))
            tier = 0 if h == row['source_sha256'] else 1 if h == row['prior_sha256'] else 2
            rank = (status not in ('equal', 'padding'), status != 'equal', tier)
            if a not in chosen or rank < chosen[a][0]:
                chosen[a] = rank, src
    # Many target copies have one compiled witness. Store it once, at its own object coordinates.
    shared, rows = {}, {}
    for a, (_, item) in sorted(chosen.items()):
        ident = digest(canonical(item))
        shared[ident] = item
        rows[f'{a:x}'] = ident
    return dict(target=NODE, base=BASE, records=rows, witnesses=shared, differences=failures)



@lru_cache(maxsize=16)
def archived(packet, file):
    path = HERE.parent / packet / file
    return bytes.fromhex(path.read_text(encoding="utf-8")) if path.suffix == '.hex' else path.read_bytes()


def project(t, plan, data):
    require(data['target'] == NODE and data['base'] == BASE, 'object provenance')
    original = (HERE / 'fields.bin').read_bytes()
    require(digest(original) == 'beea60d18e3addb0797873b6a0371536b372fa37c5dfc2f8a7c538619b24945d', 'field ledger')
    fields = unpack(original)
    by_start, witnesses = data['records'], data['witnesses']
    require(set(by_start.values()) == set(witnesses) and set(map(lambda k: int(k, 16), by_start)) <= set(plan),
            'witness references')
    for key, obj in witnesses.items():
        require(key == digest(canonical(obj)), 'object proof digest')
    summary, output = dict(base=BASE, target=NODE, scope={}, extra={}), []
    for extra, label in ((False, 'scope'), (True, 'extra')):
        total, check, controls = Counter(), Counter(), Counter()
        cie = set()
        for a, r in sorted(plan.items()):
            if r['extra'] != extra:
                continue
            f, n, code = r['frame'], r['n'], r['code']
            key = f'{a:x}'
            operands, stats = calls(r, t)
            check += stats
            total['bodies'] += 1
            total['code_bytes'] += n
            total['fde_bytes'] += 16+len(f['cfa'])
            total['tables'] += int(f['lsda'] is not None)
            total['lsda_bytes'] += len(f['lsda'] or b'')
            total['lsda_padded_bytes'] += (len(f['lsda'] or b'')+3) & ~3
            if not extra:
                start = int(r['offset'])
                old = archived(r['packet'], r['file'])[start:start+n]
                require(digest(old) == r['source_sha256'], 'archived source ' + key)
                rels = fields.get(key, [])
                require(all(k in operands for k, _ in rels), 'archived RELA operand ' + key)
                same = blank(old, rels) == blank(code, rels)
                require(same == (a != 0x46d4190), 'archive discrepancy ' + key)
                total['archive_qualified'] += int(same)
                total['archive_raw'] += int(old == code)
                total['archive_equal_bytes'] += sum(x == y for x, y in zip(old, code))
                total['archive_fields'] += len(rels)
            status, tier, job, raw, fixed = 'unbuilt', '-', '-', '-', '-'
            if key in by_start:
                src = witnesses[by_start[key]]
                job = src['job']
                fields_here = src['fields']
                check_links(r['exits'], {tuple(v) for v in fields_here}, src['exits'])
                b = bytes.fromhex(src['body'])
                require(len(b) == n and all(k in operands for k, _ in fields_here), 'compiled code boundary')
                require(blank(code, fields_here) == b, 'compiled code or RELA mismatch ' + key)
                if r['switch']:
                    require(src['switch'] == r['jump'][1] and [r['jump'][0], 2] in fields_here,
                            'switch proof ' + key)
                    total['jump_tables'] += 1
                    total['jump_entries'] += len(src['switch'])
                raw = sum(x == y for x, y in zip(b, code))
                fixed = n - 4*len(fields_here)
                tier = ('source' if digest(b) == r['source_sha256'] else
                        'prior' if digest(b) == r['prior_sha256'] else 'other')
                status, ci, fr, ls = placed(t, f, src)
                total['built'] += 1
                total['built_bytes'] += n
                total['fresh_raw_equal_bytes'] += raw
                total['fresh_fixed_bytes'] += fixed
                total['fresh_code_' + tier] += 1
                total[status] += 1
                if status == 'equal':
                    cie.add(f['cie_va'])
                    total['exact_code_bytes'] += n
                    total['exact_fde_bytes'] += len(fr)
                    total['exact_lsda_padded_bytes'] += len(ls)
                    total['exact_lsda_bytes'] += len(f['lsda'] or b'')
                    total['exact_tables'] += int(bool(ls))
                    total['exact_cleanup_entries'] += stats['cleanup_entries']
                    total['exact_resume_calls'] += stats['resume_calls']
                    total['exact_cleanup_abort_calls'] += stats['cleanup_abort_calls']
                    total['exact_rows'] += len(f['sites'] or ())
                    total['exact_filtered'] += stats['filter']
                    total['exact_protected_calls'] += stats['protected_calls']
                    total['exact_header_bytes'] += 8
                    total['exact_new_vs_bulk'] += int(r['baseline'] == '-')
                    total['exact_weak_code'] += int(fixed < 8)
                    total['exact_' + tier] += 1
                    total['exact_switches'] += int(bool(r['switch']))
            row = [key, n, hex(r['hdr']), hex(f['cie_va']), hex(f['fde']), 16+len(f['cfa']),
                   hex(f['lsda_va'] or 0), len(f['lsda'] or b''), len(f['sites'] or ()), stats['filter'],
                   stats['protected_calls'], status, tier, job, raw, fixed, r['baseline']]
            output.append('\t'.join(map(str, row)))
        for a, why, job, path, name, src in data['differences']:
            if plan[a]['extra'] == extra:
                if src is not None:
                    require(blank(plan[a]['code'], src['fields']) == bytes.fromhex(src['body']),
                            'alternate object code')
                    require(placed(t, plan[a]['frame'], src)[0] == why != 'equal', 'contrary evidence')
                else:
                    require(why == 'no-fde', 'missing record')
                controls[why] += 1
        total['shared_cie_bytes'] = sum(len(t._record_bytes(a)) for a in cie)
        summary[label] = dict(results=dict(total), instruction_checks=dict(check),
                              alternate_records=dict(controls))
    header = ('va\tlength\thdr\tcie\tfde\tfde_length\tlsda\tlsda_length\trows\tfiltered\tprotected_calls'
              '\tresult\tbody_link\tjob\traw_equal\tfixed\tbulk')
    return summary, '\n'.join([header, *output, ''])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--objects', type=Path, help='fresh object directories, one per job in builds.txt')
    ap.add_argument('--output', type=Path, help='save an independent replay under work/')
    args = ap.parse_args()
    plan, t = scope(), uw.load_target()
    target(t, plan)
    if args.objects:
        candidates, alternate = [], []
        for job in (HERE / 'builds.txt').read_text(encoding="utf-8").splitlines():
            batch, diffs = compare_build(t, plan, args.objects / job)
            candidates.append(batch)
            alternate.extend(diffs)
        data = unpack(pack(assess(t, plan, candidates, alternate)))
    else:
        data = unpack((HERE / 'objects.bin').read_bytes())
    summary, rows = project(t, plan, data)
    text = json.dumps(summary, sort_keys=True, indent=2) + '\n'
    print(text, end='')
    if args.output:
        out = args.output.resolve()
        require(out.is_relative_to(ROOT / 'work') and out != ROOT / 'work', 'use work/ for scratch')
        out.mkdir(parents=True, exist_ok=False)
        (out / 'results.json').write_text(text, encoding="utf-8")
        (out / 'records.tsv').write_text(rows, encoding="utf-8")
        (out / 'objects.bin').write_bytes(pack(data))
    else:
        require((HERE / 'results.json').read_text(encoding="utf-8") == text, 'frozen totals')
        require((HERE / 'records.tsv').read_text(encoding="utf-8") == rows, 'per-record replay')
        if args.objects:
            # The chosen raw code, fields, unwind content and switch destinations must
            # all recur. A different checkout path may change symbol and CGU hashes.
            old = unpack((HERE / 'objects.bin').read_bytes())
            for a, key in old['records'].items():
                before = old['witnesses'][key]
                now = data['witnesses'][data['records'][a]]
                for field in ('body', 'fields', 'cie', 'lsda', 'switch', 'exits'):
                    require(before.get(field) == now.get(field), f'{a} {field}')
                require(before['fde'][16:] == now['fde'][16:], 'recompiled FDE outside back-reference')
        print('verified #115 static Action Wire records')


if __name__ == '__main__':
    main()
