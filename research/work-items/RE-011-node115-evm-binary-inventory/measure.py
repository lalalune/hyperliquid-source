#!/usr/bin/env python3
"""Measure the other parts of the identity bar for the functions that inventory.tsv counts as owned. See README.md.

  measure.py --write    inventory.py --write, then fields.tsv, unwind.tsv, data.tsv, calls.tsv and measure.json from the binary and the records of this checkout
  measure.py --check    find every reference and call again from the binary, compare the tables with the records, controls

unwind.tsv  one row per owned function: the best verdict of the committed unwind ledgers (tools/unwind_registry.py proves each `equal` again)
data.tsv    one row per address in .rodata, .data.rel.ro or .data that an owned function refers to, and the registered data window around it
calls.tsv   one row per function that an owned function calls, jumps to or takes the address of, and its registered window
"""
import bisect, collections, json, struct, sys
from pathlib import Path

import fields as F
import inventory as I

HERE, ROOT = I.HERE, I.ROOT
PARTS = ('.rodata', '.data.rel.ro', '.data')
UNWIND = 'start bytes verdict evidence'.split()
DATA = 'section address what functions first_user window owner size'.split()
CALLS = 'target functions first_user how owner compare_state label'.split()


def owned():
    return [int(r['start'], 16) for r in I.read('inventory.tsv') if I.counted(r)]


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
    """(kind, address, has an operand-size prefix) for every branch out, rip-relative operand and call; a second decode beside scan.py, on operands."""
    import capstone
    from capstone import x86 as X
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for i in md.disasm(b.image.read('.text', a, b.size[a]), a):
        call = i.group(X.X86_GRP_CALL)
        branch = call or i.group(X.X86_GRP_JUMP)
        for o in i.operands:
            if o.type == X.X86_OP_MEM and o.mem.base == X.X86_REG_RIP:
                yield 'call' if call else 'jump' if branch else 'address', i.address + i.size + o.mem.disp, 0x66 in i.prefix
            elif o.type == X.X86_OP_IMM and branch and (call or not a <= o.imm < b.end[a]):
                yield 'call' if call else 'jump', o.imm, False


def references(b, starts):
    """-> data references by address, functions by address, imports by GOT slot, other sections, count of indirect calls"""
    im, inside, names = b.image, {}, imported(b.image)
    data, code, imports, other = (collections.defaultdict(set) for _ in range(4))
    how, indirect = collections.defaultdict(set), 0

    def section(va):
        if va not in inside:
            inside[va] = next((n for n, (at, _, length, *_) in im.sections.items() if at and at <= va < at + length), 'none')
        return inside[va]

    def place(a, to, kind):
        got = section(to) in ('.got', '.got.plt')
        if got:
            slot, to = to, im.relative.get(to)
            if to is None:
                imports[names.get(slot, 'GOT slot %#x without a symbol' % slot)].add(a)
                return
        s = section(to)
        if s == '.plt':
            slot = stub(im, to)
            imports[names.get(slot, 'GOT slot %#x without a symbol' % slot)].add(a)
        elif s == '.text':
            home = b.containing(to)
            if home is None:
                other['.text outside every frame record'].add(a)
            elif home != a:
                code[home].add(a)
                how[home].add(kind)
        elif s in PARTS:
            data[s, to].add(a)
        else:
            other[s].add(a)
    for a in starts:
        indirect += b.row[a].indirect
        for kind, to, _ in decode(b, a):
            place(a, to, kind)
    return data, code, imports, other, how, indirect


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
    top = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    rows = list(top.get('data_windows') or [])
    for s in top['shards']:
        d = json.loads((ROOT / (s if isinstance(s, str) else s['path'])).read_text(encoding="utf-8"))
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
        o = reg.get(f, ('', '', 'none'))
        out.append(['%#x' % f, str(len(users)), '%#x' % min(users), ' '.join(sorted(how[f])), o[0], o[2], o[1]])
    return out


def unwind_table(starts, size):
    """Best verdict of the ledgers (proved again by tools/unwind_registry.py), and `equal` where data windows of compiled bytes cover the frame record
    and the exception table (unwind_states of the action-wire closing table)."""
    sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'research/work-items/RE-010-i3912-action-wire-closing-table')]
    import close, unwind_registry
    node = close.Node()
    got, states = unwind_registry.import_ledgers(node.unwind), close.unwind_states(node, own=False)
    out = []
    for a in starts:
        verdict, evidence = (got[a]['result'], got[a]['evidence'].removeprefix('research/work-items/')) if a in got else ('no verdict', '')
        if verdict != 'equal' and states.get(a) == 'equal':
            verdict, evidence = 'equal', 'data windows over .eh_frame and .gcc_except_table, or the body ledger'
        elif verdict == 'no verdict' and states.get(a):
            verdict = states[a]
        out.append(['%#x' % a, str(size[a]), verdict, evidence])
    return out


def numbers(unwind, data, calls, fields, extra):
    by = lambda rows, i: dict(sorted(collections.Counter(r[i] or 'none' for r in rows).items()))  # noqa: E731
    first = lambda rows, f: [r[0] if len(r) != 8 else r[1] for r in rows if f(r)]  # noqa: E731
    out = {'owned_functions': len(unwind), 'unwind': by(unwind, 2), 'unwind_not_equal': {k: first(unwind, lambda r: r[2] == k) for k in sorted({r[2] for r in unwind}) if k != 'equal'}}
    out['open_fields'] = {'fields': len(fields), 'windows': len({r[0] for r in fields}), 'destination_in': by(fields, 7), 'destination_not_in_a_window': sum(not r[8] for r in fields)}
    for s in PARTS:
        mine = [r for r in data if r[0] == s]
        out[s] = {'referenced_addresses': len(mine), 'in_a_data_window': sum(bool(r[5]) for r in mine), 'without': sum(not r[5] for r in mine),
                  'owned_functions_with_one_without': extra[s]}
    direct = [r for r in calls if r[3] != 'address']
    out['call_targets'] = {'functions_called_or_jumped_to': len(direct), 'states': by(direct, 5), 'without_a_window': first(direct, lambda r: r[5] == 'none')}
    taken = [r for r in calls if r[3] == 'address']
    out['functions_only_taken_by_address'] = {'functions': len(taken), 'states': by(taken, 5), 'without_a_window': first(taken, lambda r: r[5] == 'none')}
    return out | extra['calls']


def extras(found, data):
    d, _, imports, other, _, indirect = found
    bare = {(r[0], int(r[1], 16)) for r in data if not r[5]}
    return {s: len(set().union(*(u for k, u in d.items() if k[0] == s and k in bare))) for s in PARTS} | {
        'calls': {'imported_symbols': sorted(imports), 'calls_through_a_pointer': indirect,
                  'other_places': {k: len(v) for k, v in sorted(other.items())}}}


def rows_of(name):
    return [list(r.values()) for r in I.read(name)]


def write():
    reg, cover = I.registry(), Cover(windows())
    I.write(reg)
    b, starts = I.features.Binary(), owned()
    found = references(b, starts)
    data, calls = data_table(b, found[0], cover), call_table(found[1], found[4], reg)
    unwind = unwind_table(starts, b.size)
    fields = F.table(b, sys.modules[__name__], F.opened(reg, starts), reg, cover)
    for name, columns, rows in (('unwind.tsv', UNWIND, unwind), ('data.tsv', DATA, data), ('calls.tsv', CALLS, calls), ('fields.tsv', F.FIELDS, fields)):
        (HERE / name).write_text(I.text(columns, rows), encoding="utf-8")
    out = numbers(unwind, data, calls, fields, extras(found, data))
    (HERE / 'measure.json').write_text(json.dumps(out, indent=2) + '\n', encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        write()
    elif sys.argv[1:] == ['--check']:
        import checks
        checks.measured()
    else:
        raise SystemExit(__doc__)
