#!/usr/bin/env python3
"""Measure the points of the identity bar for the functions that inventory.tsv lists for exchange. See README.md.

  bar.py --write    write the tables below from the binary and the registry of this checkout (audit.py --write first)
  bar.py --check    find every reference again from the binary, compare the tables, run the corruption controls

fields.tsv   relocation fields that a matching window still leaves open: type, destination in #115, and what stands there
calls.tsv    functions that a listed function calls, jumps to or takes the address of (also through .got), with owner and compare state
data.tsv     addresses in .rodata, .data.rel.ro, .data that a listed function refers to, with the registered data window around each
callees.tsv  per window: its relocation fields that reach code (directly or through .got), and how many of them have a record that names the compiled
             symbol. For the others nothing on main says which function the compiled object called
unwind.tsv   best verdict on the unwind record and exception table of every listed function
The reference reader, the unwind reader and the data window reader are measure.py of RE-001-node115-l1-shared-binary-inventory.
"""
import collections, json, struct, sys

import exchange_inventory as X
import measure as M  # of the l1-shared packet, through the path that exchange_inventory sets

HERE, ROOT, text = X.HERE, X.ROOT, X.text
CALLEES = 'start bytes code_fields symbol_recorded no_symbol_recorded'.split()
FIELDS = 'start offset type destination section target owner state'.split()


def starts_of(rows):
    return [int(r['start'], 16) for r in rows if X.listed(r)]


def records(w):
    """The relocation records of a registry row. They stand in the row, or a pointer leads to a list or to one record."""
    ref = w['relocations']
    if isinstance(ref, list):
        return ref
    v = json.loads((ROOT / ref['path']).read_text())
    p = ref['pointer']
    for k in p if isinstance(p, list) else p.strip('/').split('/'):
        v = v[int(k)] if isinstance(v, list) else v[k]
    return [v] if isinstance(v, dict) else v


def open_fields(b, rows, windows, cover):
    """Fields whose bytes in the registered body are not those of #115. The destination is read from #115, so `known` says only that something registered stands there."""
    out, im = [], b.image
    state = {r['start']: r['compare_state'] for r in rows}
    for r in rows:
        a = int(r['start'], 16)
        w = windows.get(a)
        if not X.listed(r) or r['compare_state'] != 'relocation-qualified' or not w:
            continue
        code = im.read('.text', a, b.size[a])
        s = w['source']
        body = (ROOT / s['path']).read_bytes()[s.get('offset', 0):][:s['length']]
        refs = {to for _, to, _ in M.decode(b, a)}
        for f in records(w):
            at = f['offset'] if isinstance(f, dict) else f[0]
            kind = f.get('type') or f.get('kind') or f.get('role') or '' if isinstance(f, dict) else f[1]
            if code[at:at + 4] == body[at:at + 4]:
                continue
            to = goal(a, at, code, refs)
            if to is None:
                out.append([r['start'], str(at), str(kind), '', 'not an operand', '', '', 'unknown'])
                continue
            section, target = b.section(to), to
            if section in ('.got', '.got.plt'):
                target = im.relative.get(to)
            if target is not None and b.section(target) == '.text':
                home = b.containing(target)
                o = X.owner_of(windows[home]) if home in windows else ''
                out.append([r['start'], str(at), str(kind), '%#x' % to, section, '%#x' % target, o, 'registered' if o else 'no window'])
            elif section in M.PARTS:
                c = cover.of(to)
                out.append([r['start'], str(at), str(kind), '%#x' % to, section, '', c[3] if c else '', 'data window ' + c[2] if c else 'no data window'])
            else:
                out.append([r['start'], str(at), str(kind), '%#x' % to, section, '', '', 'import or other'])
    return out


def goal(a, at, code, refs):
    """Destination of the field at offset `at`: the rip-relative operand of the function that the four bytes there lead to."""
    d, = struct.unpack_from('<i', code, at)
    return next((x for x in (a + at + k + d for k in (4, 5, 6, 8, 12)) if x in refs), None)


def callees(b, rows, windows):
    """Records of the row or, if a packet filled the fields, of the row it replaced."""
    out = []
    for r in rows:
        a = int(r['start'], 16)
        if not X.listed(r) or r['compare_state'] not in X.MATCHED:
            continue
        code, refs, named, total = b.image.read('.text', a, b.size[a]), {to for _, to, _ in M.decode(b, a)}, set(), set()
        w = windows[a]
        while w:
            for f in records(w) if w.get('relocations') else ():
                if isinstance(f, dict) and f['offset'] + 4 <= len(code):
                    to = goal(a, f['offset'], code, refs)
                    if to is not None and b.section(to) in ('.text', '.plt', '.got', '.got.plt'):
                        total.add(f['offset'])
                        if f.get('symbol'):
                            named.add(f['offset'])
            w = w.get('prior_candidate')
        out.append([r['start'], r['bytes'], str(len(total)), str(len(named)), str(len(total - named))])
    return out


def call_targets(code, windows, index, rows):
    state = X.states([windows[f] for f in code if f in windows], index)
    here = {int(r['start'], 16): r for r in rows}
    named = {int(r['start_va'], 16): r for r in X.base.owner_table()}
    out = {}
    for f in code:
        if f in windows:
            out[f] = X.owner_of(windows[f]), ' '.join((windows[f].get('label') or '').split())[:100], state[f]
        elif f in here:
            r = here[f]
            out[f] = {'owned': X.ME}.get(r['decision'], r['decision'].partition(':')[2] or 'undecided, lead ' + r['lead']), r['evidence'][:100], 'none'
        else:
            r = named.get(f, {})
            out[f] = (r.get('owner') or 'not known').removeprefix('component:'), 'owner table: %s %s' % (r.get('class', ''), r.get('rule', '')), 'none'
    return out


def numbers(rows, fields, unwind, data, calls, found):
    out = M.numbers(unwind, data, calls, M.extras(found, data))
    out['listed_functions'] = out.pop('owned_functions')
    out['open_relocation_fields'] = {'fields': len(fields), 'functions': len({f[0] for f in fields}), 'by_target': dict(sorted(collections.Counter(f[7].split(' window ')[0] for f in fields).items()))}
    return out


def tables():
    return [[list(r.values()) for r in X.table(HERE / n)] for n in ('fields.tsv', 'unwind.tsv', 'data.tsv', 'calls.tsv')]


def write():
    b, rows = M.Binary(), X.rows_of()
    starts, cover = starts_of(rows), M.Cover(M.windows())
    found = M.references(b, starts)
    windows, index = X.base.registry()
    data = M.data_table(b, found[0], cover)
    calls = M.call_table(found[1], found[4], call_targets(found[1], windows, index, rows))
    fields = open_fields(b, rows, windows, cover)
    named = callees(b, rows, windows)
    unwind = M.unwind_table(starts, b.size, b.image)
    for name, columns, t in (('fields.tsv', FIELDS, fields), ('unwind.tsv', M.UNWIND, unwind), ('data.tsv', M.DATA, data), ('callees.tsv', CALLEES, named), ('calls.tsv', M.CALLS, calls)):
        (HERE / name).write_text(text(columns, t))
    out = numbers(rows, fields, unwind, data, calls, found)
    placed = [a for a in starts if a in windows and not windows[a].get('relocations') and (windows[a].get('prior_candidate') or {}).get('relocations')]
    out['windows_whose_fields_a_packet_filled'] = len(placed)
    out['fields_that_reach_code'] = {k: sum(int(r[i]) for r in named) for i, k in enumerate(CALLEES) if i > 1} | {'functions_with_an_unnamed_one': sum(r[4] != '0' for r in named)}
    (HERE / 'bar.json').write_text(json.dumps(out, indent=1) + '\n')
    print(json.dumps(out, indent=1))


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        write()
    elif sys.argv[1:] == ['--check']:
        import exchange_checks
        exchange_checks.bar()
    else:
        raise SystemExit(__doc__)
