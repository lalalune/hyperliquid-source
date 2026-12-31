#!/usr/bin/env python3
"""Measure the other points of the identity bar for the functions that inventory.tsv counts. See README.md.

  measure.py --write    decide.py --write first, then fields.tsv, unwind.tsv, data.tsv, calls.tsv and measure.json from one registry load
  measure.py --check    find every reference, call and open field again from the binary and compare the tables with the records; controls

fields.tsv  one row per relocation field of a counted window that does not hold the bytes of #115, with the destination read from #115
unwind.tsv  one row per counted function: verdict of the unwind ledgers (tools/unwind_registry.py proves each `equal` again) and of data windows
data.tsv    one row per address in .rodata, .data.rel.ro or .data that a counted function refers to, and the registered data window around it
calls.tsv   one row per function that a counted function calls, jumps to or takes the address of, and its registered window

decode, references, what, windows and Cover are those of RE-001-node115-staking-binary-inventory/measure.py. New code, MIT.
"""
import bisect, collections, json, struct, sys

import decide as I

HERE, ROOT, W = I.HERE, I.ROOT, I.W
PARTS = ('.rodata', '.data.rel.ro', '.data')
UNWIND = 'start bytes compare_state verdict evidence'.split()
DATA = 'section address what functions first_user window owner size'.split()
CALLS = 'target functions first_user how owner compare_state window'.split()
FIELDS = 'start offset width kind symbol operand destination place covered_by'.split()
GOOD = ('equal', 'padding')


def owned():
    return [int(r['start'], 16) for r in I.table(HERE / 'inventory.tsv') if I.counted(r)]


def imported(im):
    """GOT slot -> dynamic symbol, from the GLOB_DAT and JUMP_SLOT records."""
    table, names, out = im.sections['.dynsym'], im.sections['.dynstr'], {}
    for part in ('.rela.dyn', '.rela.plt'):
        _, off, length, _ = im.sections.get(part, (0, 0, 0, 0))
        for p in range(off, off + length, 24):
            place, info, _ = struct.unpack_from('<QQq', im.data, p)
            if info & 0xffffffff in (6, 7):
                name = names[1] + struct.unpack_from('<I', im.data, table[1] + (info >> 32) * 24)[0]
                out[place] = im.data[name:im.data.index(0, name)].decode()
    return out


def stub(im, va):
    """The GOT slot that a .plt entry jumps through (jmp [rip+disp], with or without endbr64)."""
    code = im.read('.plt', va, 16)
    at = code.index(b'\xff\x25')
    return va + at + 6 + struct.unpack_from('<i', code, at + 2)[0]


def decode(b, a):
    """(kind, address, offset of the four bytes that hold it) for every branch out, rip-relative operand and call; a second decode beside scan.py."""
    import capstone
    from capstone import x86 as X
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for i in md.disasm(b.image.read('.text', a, b.size[a]), a):
        call = i.group(X.X86_GRP_CALL)
        branch = call or i.group(X.X86_GRP_JUMP)
        for o in i.operands:
            if o.type == X.X86_OP_MEM and o.mem.base == X.X86_REG_RIP:
                yield 'call' if call else 'jump' if branch else 'address', i.address + i.size + o.mem.disp, i.address - a + i.disp_offset
            elif o.type == X.X86_OP_IMM and branch and (call or not a <= o.imm < b.end[a]):
                yield 'call' if call else 'jump', o.imm, i.address - a + i.imm_offset


class Places:
    """Where an address lies, seen through the GOT and the .plt."""
    def __init__(self, b):
        self.b, self.im, self.names, self.inside = b, b.image, imported(b.image), {}

    def section(self, va):
        if va not in self.inside:
            self.inside[va] = next((n for n, (at, _, length, *_) in self.im.sections.items() if at and at <= va < at + length), 'none')
        return self.inside[va]

    def of(self, to):
        """-> (kind, address or name): import, function, code (outside every frame record), or a section"""
        if self.section(to) in ('.got', '.got.plt'):
            slot, to = to, self.im.relative.get(to)
            if to is None:
                return 'import', self.names.get(slot, 'GOT slot %#x without a symbol' % slot)
        s = self.section(to)
        if s == '.plt':
            slot = stub(self.im, to)
            return 'import', self.names.get(slot, 'GOT slot %#x without a symbol' % slot)
        if s == '.text':
            home = self.b.containing(to)
            return ('code', to) if home is None else ('function', home)
        return s, to


def references(b, starts, places):
    """-> data references by address, functions by address, imports, other sections, how each function is reached, (calls and jumps through a pointer, calls alone)"""
    data, code, imports, other, how = (collections.defaultdict(set) for _ in range(5))
    for a in starts:
        for kind, to, _ in decode(b, a):
            s, at = places.of(to)
            if s == 'import':
                imports[at].add(a)
            elif s == 'function':
                if at != a:
                    code[at].add(a)
                    how[at].add(kind)
            elif s in PARTS:
                data[s, at].add(a)
            else:
                other[s].add(a)
    return data, code, imports, other, how, (sum(b.row[a].indirect for a in starts), sum(pointer_calls(b, a) for a in starts))


def what(b, section, va):
    im = b.image
    if section == '.data.rel.ro' and im.inside(section, va, 24):
        if place := im.location(va):
            return 'Location %s:%d:%d' % place[:3]
        if va + 24 in im.relative and im.relative[va + 24] in b.end:
            return 'vtable or function table'
        if t := im.slice_at(va):
            return 'str ' + ' '.join(t.split())[:60]
        return 'pointer table' if va in im.relative else 'data without a pointer first'
    size = 16 if im.inside(section, va, 16) else 8
    head = im.read(section, va, size) if im.inside(section, va, size) else b''
    if head and all(32 <= c < 127 for c in head):
        return 'text ' + ''.join(chr(c) if chr(c).isalnum() or chr(c) in '_:/.<>`- ' else '.' for c in head)
    return 'constant or table'


def windows():
    top = json.loads((ROOT / 'research/data-windows.json').read_text())
    rows = list(top.get('data_windows') or [])
    for s in top['shards']:
        d = json.loads((ROOT / (s if isinstance(s, str) else s['path'])).read_text())
        rows += [w for k in ('windows', 'data_windows') for w in d.get(k) or ()]
    num = lambda x: int(x, 0) if isinstance(x, str) else x  # noqa: E731
    return sorted((num(w['address']), num(w['size']), w['id'], w['component']) for w in rows if w.get('target') == 'node115' and 'address' in w and w.get('section') in PARTS)


class Cover:
    def __init__(self, rows):
        self.rows, self.at = rows, [r[0] for r in rows]

    def of(self, va):
        i = bisect.bisect_right(self.at, va) - 1
        for k in range(i, max(i - 8, -1), -1):
            if self.rows[k][0] <= va < self.rows[k][0] + self.rows[k][1]:
                return self.rows[k]
        return None


def data_table(b, data, cover):
    out = []
    for (s, va), users in sorted(data.items()):
        w = cover.of(va)
        out.append([s, '%#x' % va, what(b, s, va), str(len(users)), '%#x' % min(users), w[2] if w else '', w[3] if w else '', str(w[1]) if w else ''])
    return out


def call_table(code, how, reg):
    out = []
    for f, users in sorted(code.items()):
        o = reg.get(f, ('', 'none', ''))
        out.append(['%#x' % f, str(len(users)), '%#x' % min(users), ' '.join(sorted(how[f])), o[0], o[1], o[2]])
    return out


def field_table(b, places, opened, reg, cover):
    """opened: start -> [(offset, width, kind, symbol)]"""
    out = []
    for a, fields in sorted(opened.items()):
        at = {off: (kind, to) for kind, to, off in decode(b, a)}
        for off, width, kind, symbol in sorted(fields):
            if off not in at:
                out.append(['%#x' % a, off, width, kind, symbol, 'no operand with a rip-relative or branch destination here', '', '', ''])
                continue
            how, to = at[off]
            s, end = places.of(to)
            if s == 'function':
                o = reg.get(end, ('', 'none', ''))
                got = o[2] + ' ' + o[1] if o[2] else ''
            elif s in PARTS:
                c = cover.of(end)
                got = c[2] if c else ''
            else:
                got = 'import' if s == 'import' else ''
            out.append(['%#x' % a, off, width, kind, symbol, how, end if s == 'import' else '%#x' % end, s, got])
    return [[str(v) for v in r] for r in out]


def unwind_table(rows):
    """Best verdict of the ledgers, of the action-wire packet, and of compiled data windows over .eh_frame and .gcc_except_table (work of RE-010 #3912)."""
    sys.path[:0] = [str(W / 'RE-010-i3912-action-wire-unwind-records')]
    import records, unwind_registry
    node = records.close.Node()
    ledger, states = unwind_registry.import_ledgers(node.unwind), records.close.unwind_states(node)
    out = []
    for r in rows:
        a = int(r['start'], 16)
        q = ledger.get(a) or {}
        best, evidence = q.get('result') or 'no verdict', q.get('evidence', '').removeprefix('research/work-items/')
        if best not in GOOD and states.get(a) in GOOD:
            best, evidence = states[a], 'compiled data windows over .eh_frame and .gcc_except_table'
        out.append([r['start'], r['bytes'], r['compare_state'], best, evidence])
    return out


def numbers(rows, unwind, data, calls, fields, extra):
    by = lambda t, i: dict(sorted(collections.Counter(r[i] or 'none' for r in t).items()))  # noqa: E731
    size = lambda t: {'functions': len(t), 'bytes': sum(int(r['bytes']) for r in t)}  # noqa: E731
    out = {'functions': len(unwind), 'compare_state': {k: size([r for r in rows if r['compare_state'] == k]) for k in sorted({r['compare_state'] for r in rows})}, 'unwind': by(unwind, 3),
           'open_fields': {'fields': len(fields), 'windows': len({r[0] for r in fields}), 'destination_in': by(fields, 7), 'destination_not_in_a_window': sum(not r[8] for r in fields)}}
    for s in PARTS:
        mine = [r for r in data if r[0] == s]
        out[s] = {'referenced_addresses': len(mine), 'in_a_data_window': sum(bool(r[5]) for r in mine), 'without': sum(not r[5] for r in mine), 'functions_with_one_without': extra[s]}
    direct, taken = [r for r in calls if r[3] != 'address'], [r for r in calls if r[3] == 'address']
    out['call_and_jump_targets'] = {'functions': len(direct), 'states': by(direct, 5)}
    out['only_taken_by_address'] = {'functions': len(taken), 'states': by(taken, 5)}
    return out | extra['calls']


def pointer_calls(b, a):
    """Calls (not jumps) of a body whose target is a register or memory that is not rip-relative."""
    import capstone
    from capstone import x86 as X
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    return sum(i.group(X.X86_GRP_CALL) and i.operands[0].type != X.X86_OP_IMM and not (i.operands[0].type == X.X86_OP_MEM and i.operands[0].mem.base == X.X86_REG_RIP)
               for i in md.disasm(b.image.read('.text', a, b.size[a]), a) if i.operands)


def extras(found, data):
    d, _, imports, other, _, indirect = found
    bare = {(r[0], int(r[1], 16)) for r in data if not r[5]}
    return {s: len(set().union(*(u for k, u in d.items() if k[0] == s and k in bare))) for s in PARTS} | {
        'calls': {'imported_symbols': len(imports), 'calls_through_a_pointer': indirect[1], 'jumps_through_a_pointer': indirect[0] - indirect[1], 'other_places': {k: len(v) for k, v in sorted(other.items())}}}


def rows_of(name):
    return [list(r.values()) for r in I.table(HERE / name)]


def write():
    reg, cover = I.registry(), Cover(windows())
    I.write(reg)
    rows = [r for r in I.table(HERE / 'inventory.tsv') if I.counted(r)]
    b, starts = I.features.Binary(), owned()
    places = Places(b)
    found = references(b, starts, places)
    data, calls = data_table(b, found[0], cover), call_table(found[1], found[4], reg)
    fields = field_table(b, places, I.opened(reg, starts), reg, cover)
    unwind = unwind_table(rows)
    for name, columns, t in (('fields.tsv', FIELDS, fields), ('unwind.tsv', UNWIND, unwind), ('data.tsv', DATA, data), ('calls.tsv', CALLS, calls)):
        (HERE / name).write_text(I.text(columns, t))
    out = numbers(rows, unwind, data, calls, fields, extras(found, data))
    (HERE / 'measure.json').write_text(json.dumps(out, indent=1, sort_keys=True) + '\n')
    print(json.dumps(out, indent=1, sort_keys=True))


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        write()
    elif sys.argv[1:] == ['--check']:
        import ob_checks
        ob_checks.measured()
    else:
        raise SystemExit(__doc__)
