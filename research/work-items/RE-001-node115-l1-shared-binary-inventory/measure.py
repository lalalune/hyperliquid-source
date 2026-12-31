#!/usr/bin/env python3
"""Measure the other parts of the identity bar for the functions that inventory.tsv counts as owned. See README.md.

  measure.py --write    unwind.tsv, data.tsv, calls.tsv, operands.tsv and measure.json from the binary and the records of this checkout
  measure.py --check    find every reference and call again from the binary, compare the tables with the records, controls

unwind.tsv  one row per owned function: the best verdict of the committed unwind ledgers (tools/unwind_registry.py proves each `equal` again)
data.tsv    one row per address in .rodata, .data.rel.ro or .data that an owned function refers to, and the registered data window around it
calls.tsv   one row per function that an owned function calls, jumps to or takes the address of, and its registered window. A target without a
            window gets the owner that inventory.tsv or the owner tables give it, or `not known`
operands.tsv one row per owned function whose data operands are not all shown to hold the content of #115, from RE-001-node115-five-operand-audit
The first version is measure.py of RE-001-node115-vaults-binary-inventory.
"""
import bisect, collections, csv, io, json, lzma, re, struct, sys

import l1_shared_inventory as I

HERE, ROOT = I.HERE, I.ROOT
PARTS = ('.rodata', '.data.rel.ro', '.data')
UNWIND = 'start bytes verdict evidence'.split()
DATA = 'section address what functions first_user window owner size'.split()
CALLS = 'target functions first_user how owner compare_state label'.split()


def owned():
    return [int(r['start'], 16) for r in I.read('inventory.tsv') if I.counted(r)]


class Binary(I.features.Binary):
    """features.Binary with the section of an address."""

    def section(self, va):
        return next((n for n, (at, _, length, *_) in self.image.sections.items() if at and at <= va < at + length), 'none')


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
    """(kind, address, has an operand-size prefix) for every branch out, rip-relative operand and call. scan.py computes the same addresses from the
    encoding, so the two can be compared."""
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


AUDIT = I.W / 'RE-001-node115-five-operand-audit'
OPERANDS = 'start bytes compare_state differs never_compiled not_recorded audited'.split()
OPEN = {'differs': 0, 'never compiled': 1, 'not recorded in the evidence': 2}


def audited():
    """Window -> number of its data operands per class of the operand audit."""
    out = collections.defaultdict(collections.Counter)
    for r in csv.DictReader(io.StringIO(lzma.decompress((AUDIT / 'findings.tsv.xz').read_bytes()).decode()), delimiter='\t', quoting=csv.QUOTE_NONE):
        out[int(r['window'], 16)][r['class']] += 1
    return out


def operand_table(b, rows):
    """Owned functions with a window whose data operands are open. A function that the audit did not see counts with every data operand not recorded."""
    seen, out = audited(), []
    for r in rows:
        a = int(r['start'], 16)
        if not I.counted(r) or r['compare_state'] == 'none':
            continue
        if a in seen:
            n = [seen[a][k] for k in OPEN]
        else:
            n = [0, 0, sum(b.section(to) in PARTS for _, to, _ in decode(b, a))]
        if any(n):
            out.append([r['start'], r['bytes'], r['compare_state'], *map(str, n), 'yes' if a in seen else 'no'])
    return out


def references(b, starts):
    """-> data references by address, functions by address, imports by GOT slot, other sections, count of indirect calls"""
    im, names, section = b.image, imported(b.image), b.section
    data, code, imports, other = (collections.defaultdict(set) for _ in range(4))
    how, indirect = collections.defaultdict(set), 0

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


UNWIND_PACKETS = 'RE-002-node115-unwind-comparison', 'RE-002-i11364-build-variants'


def uleb(data, at):
    v = s = 0
    while True:
        c = data[at]
        v |= (c & 127) << s
        at, s = at + 1, s + 7
        if c < 128:
            return v, at


def frames(im):
    """start -> (record address, record size, LSDA address or 0), read from .eh_frame here and not by tools/fde_extents.py."""
    base, _, size, _ = im.sections['.eh_frame']
    data, out, augment, at = im.read('.eh_frame', base, size), {}, {}, 0
    while at + 4 <= size:
        length, = struct.unpack_from('<I', data, at)
        if not length:
            break
        cie, = struct.unpack_from('<I', data, at + 4)
        if not cie:
            end = data.index(0, at + 9)
            augment[at] = b'L' in data[at + 9:end]
        else:
            place = base + at + 8
            start, extent = struct.unpack_from('<iI', data, at + 8)
            n, p = uleb(data, at + 16)
            lsda = 0
            if augment[at + 4 - cie] and n >= 4:
                d, = struct.unpack_from('<i', data, p)
                lsda = base + p + d if d else 0
            out[place + start] = (base + at, length + 4, lsda, extent)
        at += length + 4
    return out


def lsda_size(im, va):
    """Header, call sites and action table up to the end of the type table (or of the action records that the call sites reach)."""
    base, _, size, _ = im.sections['.gcc_except_table']
    data, at = im.read('.gcc_except_table', va, min(65536, base + size - va)), 0
    if data[0] != 0xFF:
        raise ValueError('landing pad base')
    at, tt = 2, None
    if data[1] != 0xFF:
        n, at = uleb(data, at)
        tt = at + n
    n, at = uleb(data, at + 1)
    if tt is not None:
        return tt
    end, last = at + n, 0
    while at < end:
        for _ in range(4):
            v, at = uleb(data, at)
        last = max(last, v)
    if last:
        p = end + last - 1
        for _ in range(2):
            _, p = uleb(data, p)
        return p
    return end


def verdicts():
    """start -> {verdict: packet} from the committed unwind comparisons that list one verdict per function."""
    out = collections.defaultdict(dict)
    known = {'equal': 'equal', 'padding': 'padding', 'call-site-ranges': 'different'}
    for folder in sorted(p.parent for p in I.W.glob('*/results.tsv') if 'unwind' in p.parent.name or p.parent.name in UNWIND_PACKETS):
        rows = I.table(folder / 'results.tsv')
        if rows and 'start' in rows[0] and 'result' in rows[0]:
            for r in rows:
                if r['result'] in known:
                    out[int(r['start'], 16)].setdefault(known[r['result']], folder.name)
    for name in ('RE-001-i3914-l1-shared-unwind-objects', 'RE-001-i3914-l1-shared-unwind-rebuilt'):
        for r in json.loads((I.W / name / 'records.json').read_text())['records']:
            out[int(r['start'], 16)].setdefault('equal' if all(r['equal'].values()) else 'different', name)
    for r in I.table(I.W / 'RE-001-i3914-l1-shared-list-data/unwind/results.tsv'):
        if r['result'] == 'equal':
            out[int(r['start'], 16)].setdefault('equal', 'RE-001-i3914-l1-shared-list-data')
    for r in I.table(I.W / 'RE-008-node115-consensus-unwind-join/supplement.tsv'):
        if r['unwind'] in known:
            out[int(r['start'], 16)].setdefault(known[r['unwind']], 'RE-008-node115-consensus-unwind-join')
    return out


def predicted(w):
    """A record rebuilt from the machine code of the node's function, not taken from a compiled object: no verdict about our build."""
    return bool(re.search(r'rebuilt from (the machine code|registered \.text)', w.get('source_kind', '')))


def windows(parts=PARTS, every=True):
    top = json.loads((ROOT / 'research/data-windows.json').read_text())
    rows = list(top.get('data_windows') or [])
    for s in top['shards']:
        d = json.loads((ROOT / (s if isinstance(s, str) else s['path'])).read_text())
        rows += [w for k in ('windows', 'data_windows') for w in d.get(k) or ()]
    num = lambda x: int(x, 0) if isinstance(x, str) else x  # noqa: E731
    return sorted((num(w['address']), num(w['size']), w['id'], w['component']) for w in rows if w.get('target') == 'node115' and 'address' in w and w.get('section') in parts and (every or not predicted(w)))


class Cover:
    def __init__(self, rows):
        self.rows, self.at = rows, [r[0] for r in rows]

    def of(self, va):
        i = bisect.bisect_right(self.at, va) - 1
        for k in range(i, max(i - 8, -1), -1):
            if self.rows[k][0] <= va < self.rows[k][0] + self.rows[k][1]:
                return self.rows[k]
        return None

    def whole(self, va, size):
        end = va + size
        while va < end:
            w = self.of(va)
            if not w:
                return False
            va = w[0] + w[1]
        return True


def data_table(b, data, cover):
    out = []
    for (s, va), users in sorted(data.items()):
        w = cover.of(va)
        out.append([s, '%#x' % va, ' '.join(what(b, s, va).split()), str(len(users)), '%#x' % min(users), w[2] if w else '', w[3] if w else '', str(w[1]) if w else ''])
    return out


def call_table(code, how, reg):
    out = []
    for f, users in sorted(code.items()):
        o = reg.get(f, ('', '', 'none'))
        out.append(['%#x' % f, str(len(users)), '%#x' % min(users), ' '.join(sorted(how[f])), o[0], o[2], o[1]])
    return out


def known(code):
    """Call target -> (owner, label, compare state). Without a window: the owner that inventory.tsv or the owner tables give, with its reason."""
    windows, index = I.registry()
    state = I.states([windows[f] for f in code if f in windows], index)
    here = {int(r['start'], 16): r for r in I.read('inventory.tsv')}
    named = {int(r['start_va'], 16): r for r in I.owner_table()}
    out = {}
    for f in code:
        if f in windows:
            out[f] = I.owner_of(windows[f]), ' '.join((windows[f].get('label') or '').split())[:120], state[f]
        elif f in here and here[f]['decision'] != 'undecided':
            out[f] = 'l1-shared' if here[f]['decision'] == 'owned' else here[f]['decision'].partition(':')[2], 'inventory.tsv: ' + here[f]['evidence'][:120], 'none'
        elif f in named and named[f]['owner']:
            out[f] = named[f]['owner'] + ('' if named[f]['class'] in ('proof', 'strong') else ' (lead)'), 'owner table: %s %s' % (named[f]['class'], named[f]['rule']), 'none'
        else:
            out[f] = 'not known', '', 'none'
    return out


def unwind_table(starts, size, image):
    """Best verdict of tools/unwind_registry.py; else of the packets that it does not read; else `equal` if data windows
    hold the whole FDE and LSDA. Windows predicted from the node's own code do not count."""
    sys.path.insert(0, str(ROOT / 'tools'))
    import unwind_registry
    got, seen, out = unwind_registry.import_ledgers(unwind_registry.uc.load_target()), verdicts(), []
    fde, eh, lsda = frames(image), Cover(windows(('.eh_frame',), False)), Cover(windows(('.gcc_except_table',), False))
    for a in starts:
        result, source = (got[a]['result'], got[a]['evidence'].removeprefix('research/work-items/')) if a in got else ('no verdict', '')
        if result != 'equal':
            at, n, table, _ = fde[a]
            if 'equal' in seen.get(a, {}):
                result, source = 'equal', seen[a]['equal']
            elif eh.whole(at, n) and (not table or lsda.whole(table, lsda_size(image, table))):
                result, source = 'equal', 'data window ' + eh.of(at)[2]
        out.append(['%#x' % a, str(size[a]), result, source])
    return out


def numbers(unwind, data, calls, extra):
    by = lambda rows, i: dict(sorted(collections.Counter(r[i] or 'none' for r in rows).items()))  # noqa: E731
    first = lambda rows, f: [r[0] if len(r) != 8 else r[1] for r in rows if f(r)]  # noqa: E731
    out = {'owned_functions': len(unwind), 'unwind': by(unwind, 2), 'unwind_not_equal': {k: first(unwind, lambda r: r[2] == k) for k in sorted({r[2] for r in unwind}) if k != 'equal'}}
    for s in PARTS:
        mine = [r for r in data if r[0] == s]
        out[s] = {'referenced_addresses': len(mine), 'in_a_data_window': sum(bool(r[5]) for r in mine), 'without': sum(not r[5] for r in mine),
                  'owned_functions_with_one_without': extra[s]}
    direct = [r for r in calls if r[3] != 'address']
    out['call_targets'] = {'functions_called_or_jumped_to': len(direct), 'states': by(direct, 5), 'without_a_window': first(direct, lambda r: r[5] == 'none'), 'without_a_known_owner': first(direct, lambda r: r[4] == 'not known')}
    taken = [r for r in calls if r[3] == 'address']
    out['functions_only_taken_by_address'] = {'functions': len(taken), 'states': by(taken, 5), 'without_a_window': first(taken, lambda r: r[5] == 'none')}
    return out | extra['calls']


def operand_numbers(rows):
    return {'functions_with_an_open_data_operand': len(rows), **{k: sum(int(r[3 + i]) for r in rows) for k, i in OPEN.items()},
            'functions_not_audited': sum(r[6] == 'no' for r in rows)}


def extras(found, data):
    d, _, imports, other, _, indirect = found
    bare = {(r[0], int(r[1], 16)) for r in data if not r[5]}
    return {s: len(set().union(*(u for k, u in d.items() if k[0] == s and k in bare))) for s in PARTS} | {
        'calls': {'imported_symbols': sorted(imports), 'calls_through_a_pointer': indirect,
                  'other_places': {k: len(v) for k, v in sorted(other.items())}}}


def placed(starts):
    """Owned windows without a relocation field left whose earlier version had some: a packet wrote the #115 addresses into the fields. That shows no operand right."""
    mine = [w for a, w in I.registry()[0].items() if a in starts]
    return sum(not w.get('relocations') and bool((w.get('prior_candidate') or {}).get('relocations')) for w in mine)


def rows_of(name):
    return [list(r.values()) for r in I.read(name)]


def write():
    b, starts, cover = Binary(), owned(), Cover(windows())
    found = references(b, starts)
    data, calls = data_table(b, found[0], cover), call_table(found[1], found[4], known(found[1]))
    wrong = operand_table(b, I.read('inventory.tsv'))
    unwind = unwind_table(starts, b.size, b.image)
    for name, columns, rows in (('unwind.tsv', UNWIND, unwind), ('data.tsv', DATA, data), ('calls.tsv', CALLS, calls), ('operands.tsv', OPERANDS, wrong)):
        (HERE / name).write_text(I.text(columns, rows))
    out = numbers(unwind, data, calls, extras(found, data)) | {'operands': operand_numbers(wrong), 'windows_with_placed_relocation_fields': placed(set(starts))}
    (HERE / 'measure.json').write_text(json.dumps(out, indent=2, sort_keys=True) + '\n')
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        write()
    elif sys.argv[1:] == ['--check']:
        import checks
        checks.measured()
    else:
        raise SystemExit(__doc__)
