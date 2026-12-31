"""Join the independent #115 instruction, placement and referent comparisons."""
import argparse
from collections import Counter
import csv
from copy import deepcopy
from functools import lru_cache
from io import StringIO
import json
from pathlib import Path
import struct
import sys

import capstone as cs

sys.dont_write_bytecode = True
import edges
import review

HERE = Path(__file__).resolve().parent
require = edges.require
digest = edges.digest

# These are the initial ELF images only. The last 8-byte word starts
# with the little-endian Once state. The first three have one loader
# relocation to the initializer, which is checked independently below.
CELLS = {
    0x64f0190: (32, 0x15689d0, (0, 8, 24)),
    0x64f01c0: (32, 0x1568de0, (0, 24)),
    0x64f06c0: (88, 0x17785f0, (0,)),
    0x64fdfc0: (16, None, (0,)),
}
SELF = {(hex(a), off) for a in (0x2ee7a10, 0x3d8fc80) for off in (97, 209)}
INDIRECT = {'storage': 'indirect-fp', 'dependency': 'indirect-dep'}


def read(tag, name):
    return (HERE.parent / ('RE-009-i3910-' + tag) / name).read_bytes()


def unique(rows, key):
    result = {}
    for row in rows:
        k = key(row)
        require(k not in result, f'duplicate {k}')
        result[k] = row
    return result


def table(data):
    return list(csv.DictReader(StringIO(data), delimiter='\t'))


def address(text):
    return int(text, 16)


def compiler_operands(graph):
    """The 142 registered Storage functions plus the separately built Entry instance."""
    operands = []
    for name in ('edges.tsv', 'recursive.tsv'):
        operands.extend(r for r in table(graph[name])
                        if r['lane'] == 'storage' or r['start'] == '0x51eb190')
    return unique(operands, lambda r: (r['start'], address(r['field']) - address(r['start'])))


def equation(edge, ref, meta, elf):
    """Resolve the same signed field in each account, allowing distinct symbol bases."""
    loc, dest = address(edge['field']), edge['target']
    pc = address(edge['pc'])
    key = (edge['start'], loc - address(edge['start']))
    require(ref['offset'] == key[1], 'referent offset')
    if ref['to'].startswith('0x'):
        require(hex(address(ref['to']) + ref['delta']) == dest, 'referent effective address')
    else:
        require((ref['to'], ref['delta']) == (dest, 0), 'referent import')
    disp, = struct.unpack('<i', elf.read(loc, 4))
    effective = address(edge.get('address', dest))
    require(loc + 4 + disp == effective, 'instruction field')
    if key in SELF:
        require(meta is None and edge['start'] == dest and 'mode' not in edge and
                (ref['kind'], loc - pc, elf.read(pc, 1)) == (4, 1, b'\xe8'),
                'assembler recursion')
        return 'assembler'
    require(meta is not None and (meta['window'], meta['offset']) == key, 'missing relocation')
    require((meta['kind'], meta['pc'], meta['operand'], meta['op'], meta['disp32']) ==
            (ref['kind'], edge['pc'], edge.get('mode', 'branch'), edge.get('instruction', 'call'), disp),
            'compiler instruction')
    require(pc + meta['size'] == loc + 4 and address(meta['effective']) == effective and
            address(meta['base']) + meta['addend'] + 4 == effective, 'compiler symbol + addend')
    require(meta.get('final', meta.get('import')) == dest and
            elf.section(effective) == meta['section'], 'loader destination')
    return 'same' if ref['delta'] == meta['addend'] + 4 else 'rebased'


def cell(reg, a):
    size, init, _ = CELLS[a]
    state, length, owner, slots = reg.object(a)
    require((state, length, slots) == ('equal', size, [] if init is None else [a]), 'cell extent')
    initial = bytes(size - 8) + struct.pack('<Q', 3)
    require(reg.elf.read(a, size) == initial, 'initial file image')
    info = dict(bytes=size, owner=owner, image_sha256=digest(initial))
    if init is not None:
        require(reg.elf.dyn.get(a) == (8, init), 'cell initializer RELATIVE')
        status, n, which, mask, raw = reg.function(init)
        require(status in ('equal', 'normalized') and n > 0, 'initializer missing')
        info['initializer'] = dict(start=hex(init), bytes=n, owner=which, status=status,
                                   raw=raw, relocation_bytes=mask)
    return info


def direct(reg, graph, profiles):
    elf = reg.elf
    links = compiler_operands(graph)
    supplemental, = json.loads((HERE / 'entry8.json').read_bytes())['windows']
    a = supplemental['start']
    live = reg.code[a]
    require(a == 0x51eb190 and supplemental['end'] == live['end'] == 0x51eb7e9 and
            reg.function(a) == ('equal', 1625, 'storage/rust-alloc', 0, 1625) and
            live['id'] != supplemental['id'] and live['source']['path'] != supplemental['source']['path'],
            'registered tracker ownership')
    require(reg.source(supplemental, 1625) == reg.source(live, 1625) and
            live['target_body_sha256'] == supplemental['target_body_sha256'],
            'independent tracker comparison')
    windows = unique(json.loads(read('relocation-review', 'windows.json')), lambda w: w['start'])
    fields = unique(map(json.loads, read('relocation-review', 'fields.jsonl').splitlines()),
                    lambda m: (m['window'], m['offset']))
    require(len(windows) == 143 and len(fields) == 3268 and len(links) == 3272, 'operand scope')
    require({(s, off) for s, w in windows.items() for off in w['assembler_self_calls']} == SELF,
            'self-call inventory')
    require(set(links) == set(fields) | SELF and set(fields).isdisjoint(SELF), 'field partition')
    values = {hex(a): cell(reg, a) for a in CELLS}
    counts, modes, classes, objects = Counter(), Counter(), Counter(), Counter()
    rows, changed, mismatches = [], [], []
    for record in profiles:
        start = record['start']
        w = windows.pop(start)
        body = elf.read(address(start), record['bytes'])
        require(len(body) == w['bytes'] and digest(body) == w['placed_sha256'] == w['target_sha256']
                and len(record['fields']) == w['fields'] + len(w['assembler_self_calls']),
                f'window identity {start}')
        for ref in record['fields']:
            k = (start, ref['offset'])
            operand = links.pop(k)
            detail = fields.pop(k, None)
            reason = equation(operand, ref, detail, elf)
            classes[ref['class']] += 1
            modes[reason] += 1
            if reason == 'rebased':
                changed.append((start, hex(ref['offset']), detail['base'], detail['addend'],
                                ref['to'], ref['delta'], operand['target']))
            if ref['class'] == 'cell':
                a = address(operand['target'])
                base = reg.covering(a)
                off = a - base
                require(operand['destination'] == '.data' and base in CELLS and off in CELLS[base][2],
                        'unexpected writable destination')
                name = ref['compiled']['cell']
                counts[hex(a)] += 1
                objects[base] += 1
                rows.append((start, hex(k[1]), operand['pc'], operand['instruction'], hex(base), off, name))
            elif ref['class'] not in review.ACCEPTED:
                mismatches.append((start, hex(ref['offset']), ref['class'], operand['target']))
    require(not links and not fields and not windows, 'unconsumed field or window')
    require(set(objects) == set(CELLS) and sum(objects.values()) == 157, 'cell count')
    for a, n in objects.items():
        values[hex(a)]['uses'] = n
        values[hex(a)]['offsets'] = {str(i): counts[hex(a+i)] for i in CELLS[a][2]}
    report = dict(fields=sum(classes.values()), kinds=dict(sorted(classes.items())),
                  bases=dict(sorted(modes.items())), cells=values, differences=len(mismatches))
    return report, {
        'cells.tsv': edges.rows(('start', 'field', 'pc', 'instruction', 'object', 'offset', 'compiler_symbol'), rows),
        'rebased.tsv': edges.rows(('start', 'field', 'base', 'addend', 'referent', 'delta', 'destination'), changed),
    }


def same_source(reg, record, *, separate_owners=False):
    """Match one independent section or subsection to a retained registration."""
    prior, offset, n = record['corroboration'], record['kept_offset'], record['size']
    a = address(record['address'])
    base = reg.covering(a)
    kept = reg.objects[base]
    require(kept['id'] == record['kept'] and prior['id'] != kept['id'] and
            a == prior['address'] == base + offset and 0 <= offset and
            n == prior['size'] and offset + n <= kept['size'], 'shared object extent')
    require(record.get('kept_size', kept['size']) == kept['size'], 'retained extent')
    for field in ('target', 'section'):
        require(prior.get(field) == kept.get(field), 'shared object ' + field)
    owners = [[obj['component'], obj.get('dependency')] for obj in (prior, kept)]
    if separate_owners:
        require(record.get('owners') == owners, 'historical and retained data owners')
    else:
        require('owners' not in record and owners[0] == owners[1], 'shared object owner')
    require(reg.object(base)[0] == 'equal', 'retained object mismatch')
    first, rel = reg.source(prior, n)
    second, fields = reg.source(kept, kept['size'])
    require(prior['source']['path'] != kept['source']['path'] and
            first == second[offset:offset+n] == reg.elf.read(a, n) and
            digest(first) == prior['target_body_sha256'] == record['sha256'], 'shared object content')
    selected = [r for r in fields if offset <= r['offset'] < offset+n]
    require(len(selected) == len(rel) == record['slots'], 'shared relocation count')
    for r, s in zip(sorted(rel, key=lambda f: f['offset']), sorted(selected, key=lambda f: f['offset'])):
        require((r['offset'] + offset, r['width'], r['kind'], r['addend']) ==
                (s['offset'], s['width'], s['kind'], s['addend']) and r['width'] == 8 and
                0 <= r['offset'] <= n-8 and reg.elf.dyn.get(a + r['offset']) == (8, r['addend']),
                'shared dynamic relocation')
    return base, set(range(a, a+n))


def unwind_source(reg, record):
    """Compare the historical output before stripping any LSDA padding."""
    prior, n, m = record['corroboration'], record['size'], record['kept_size']
    a = address(record['address'])
    kept = reg.objects.get(a)
    gap = n - m
    require(kept is not None and kept['id'] == record['kept'] != prior['id'] and
            record['kept_offset'] == record['slots'] == 0 and a == prior['address'] and
            prior['size'] == n and kept['size'] == m and m > 0, 'unwind extent')
    for field in ('target', 'component', 'dependency', 'section'):
        require(prior.get(field) == kept.get(field), 'unwind ' + field)
    require(gap == 0 or (gap == 3 and kept['section'] == '.gcc_except_table' and
                         (a+n) % 4 == 0), 'unwind alignment')
    require(reg.object(a)[0] == 'equal', 'unwind live comparison')
    before, rel = reg.source(prior, n)
    after, fields = reg.source(kept, m)
    require(prior['source']['path'] != kept['source']['path'] and not rel and not fields and
            before == after + bytes(gap) == reg.elf.read(a, n) and
            digest(before) == prior['target_body_sha256'] == record['sha256'],
            'unwind independent content')
    return a, set(range(a, a+m))


def shared_data(reg, record):
    """Keep both attributions for independently registered complete objects."""
    require(record.get('kept_offset') == 0 and record.get('kept_size') == record['size'],
            'complete shared data object')
    return same_source(reg, record, separate_owners=True)


def additional_spans(reg, group):
    """Upstream joined adjacent unwind records and included LSDA alignment."""
    missing = {}
    for base, cells in group.items():
        left = set(range(base, base + reg.objects[base]['size'])) - cells
        if left:
            missing[base] = left
    # Only these bytes lack an independent local placement. The retained
    # whole objects, including their neighbours, still have to pass object().
    require(missing == {
        0x21e16c: set(range(0x21e1a5, 0x21e1a8)),
        0x24e0bc: set(range(0x24e0e1, 0x24e0e4)),
        0xbe2c5c: set(range(0xbe2c5c, 0xbe2c64)),
        0xd78218: set(range(0xd78268, 0xd782b8)),
    }, 'adjacent span changed')
    for a in (0x21e1a5, 0x24e0e1):
        require(reg.elf.read(a, 3) == bytes(3), 'LSDA alignment')
    return sum(map(len, missing.values()))


def shared_unwind(reg, record):
    """The compiler emits logical LSDAs. The ELF layout includes alignment."""
    base, cells = same_source(reg, record, separate_owners=True)
    n = record['size']
    gap = record['kept_size'] - n
    require(record['kept_offset'] == 0 and (gap == 0 or
            (0 < gap <= 3 and (base+n+gap) % 4 == 0 and
             record['corroboration']['section'] == '.gcc_except_table' and
             reg.elf.read(base+n, gap) == bytes(gap))), 'shared unwind alignment')
    return base, cells


def duplicates(reg):
    covered, result = {}, {}
    for name, check in [('overlaps', same_source), ('wave32', unwind_source),
                        ('wave33', same_source), ('wave34', same_source),
                        ('wave38', shared_data), ('wave45', same_source),
                        ('wave46', shared_unwind), ('wave48', shared_unwind)]:
        group, proposals = {}, set()
        reports = json.loads((HERE / (name + '.json')).read_bytes())
        for report in reports:
            base, span = check(reg, report)
            prior = report['corroboration']['id']
            require(prior not in proposals and base not in covered, 'repeated evidence')
            proposals.add(prior)
            cells = group.setdefault(base, set())
            require(cells.isdisjoint(span), 'duplicate credit')
            cells.update(span)
        if name == 'wave45':
            adjacent = additional_spans(reg, group)
        elif name in ('wave46', 'wave48'):
            adjacent = sum(reg.objects[base]['size'] - len(cells) for base, cells in group.items())
            count, extra = (68, 18) if name == 'wave46' else (12, 3)
            require(len(group) == len(reports) == count and adjacent == extra, 'shared object spans')
        else:
            for base, cells in group.items():
                require(len(cells) == reg.objects[base]['size'], 'partial corroboration')
        covered.update(group)
        size = sum(map(len, group.values()))
        result[name] = dict(proposals=len(reports), retained=len(group), bytes=size,
                            alignment=sum(r['size'] for r in reports) - size,
                            slots=sum(r['slots'] for r in reports))
        if name in ('wave45', 'wave46', 'wave48'):
            result[name]['upstream_only'] = adjacent
    return result


@lru_cache(maxsize=64)
def boundaries(reg, start):
    code = reg.code[start]
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    return frozenset(a for a, _, _, _ in md.disasm_lite(reg.elf.read(start, code['end'] - start), start))


def jump_table(reg, site):
    e = site['evidence']
    start, base, count = address(site['start']), address(e['base']), e['count']
    data = reg.elf.read(base, 4 * count)
    obj = reg.covering(base)
    state, n, _, _ = reg.object(obj)
    require(count > 0 and state == 'equal' and base + len(data) <= obj + n, 'jump-table extent')
    cells = [base + i for i, in struct.iter_unpack('<i', data)]
    require([hex(i) for i in cells] == e.get('cases', e.get('arms')) and
            sorted(set(cells)) == list(map(address, site['targets'])) and
            set(cells) <= boundaries(reg, start), 'jump-table arms')
    return len(cells)


def transfer(reg, decoded, site):
    require((site['start'], site['pc'], site['op'], site['operands']) ==
            (decoded['start'], decoded['pc'], decoded['instruction'], decoded['operand']),
            'indirect site')
    kind = site['classification']
    dest, names = site['targets'], site['target_symbols']
    require(not (dest and names) and len(set(dest)) == len(dest), 'mixed indirect binding')
    if kind == 'table':
        require(not names and site['op'] == 'jmp', 'switch kind')
        return kind, jump_table(reg, site)
    if kind == 'static':
        require(len(dest) + len(names) == 1, 'indirect singleton')
        if site['mechanism'] in ('got_register', 'got_import'):
            e = site['evidence']
            slot = address(e.get('slot', e.get('got')))
            value, rel = reg.elf.got(slot)
            require(([hex(value)] if rel == 8 else [value]) == dest + names and
                    bool(dest) == (rel == 8), 'indirect GOT')
        return 'fixed' if dest else 'import', 0
    if kind == 'unreachable':
        require(site.get('path_exclusion') and not names and not dest, 'path exclusion')
        return 'excluded', 0
    require(kind == 'dynamic' and not names and len(dest) in (0, 2, 3), 'dynamic transfer')
    return ('bounded' if dest else 'open'), 0


def evm_bounds(reg, record):
    """Bound decoder cleanups only. An encoder need not see a decoded object."""
    require(record['target_sha256'] == edges.SHA, 'receiver target')
    lengths = record['decoder']['lengths']
    require(lengths == {'0x39165dc': 'zero', '0x39167d9': 'positive', '0x391682b': 'zero'},
            'decoder branch split')
    cases = record['reader']['successful_tables']
    require(cases == {'zero': ['0x6403fc0'], 'positive': ['0x64040c0', '0x64040e8']},
            'decoder allocation parity')
    refined = {}
    for pc, site in record['sites'].items():
        require(site['pc'] == pc, 'decoder site')
        targets = set()
        if pc in lengths:
            require(site['method'] == 'bytes_decoded_drop' and site['evidence']['method_offset'] == '0x20',
                    'decoder slot')
            for base in cases[lengths[pc]]:
                tab = record['linked']['tables'][base]
                dest = tab['drop']
                require(tab['methods'][4] == dest and
                        reg.elf.dyn[address(base) + 32] == (8, address(dest)), 'decoder relocation')
                fde = record['fdes'][dest]
                a, end = address(dest), address(fde['end'])
                reg.elf.extent(a, end)
                require(digest(reg.elf.read(a, end-a)) == fde['sha256'], 'decoder drop body')
                targets.add(dest)
        else:
            require(site['method'] in ('bytes_input_clone', 'bytes_clone_result_drop'),
                    'unexpected encoder operation')
        tag = ('open', 'fixed', 'bounded')[len(targets)]
        refined['storage', pc] = (site['start'], site['method'], tag, sorted(targets))
    require(len(refined) == 9 and lengths.keys() <= record['sites'].keys(), 'decoder and encoder census')
    return refined


def indirect(reg, graph):
    live = unique(table(graph['indirect.tsv']), lambda x: (x['lane'], x['pc']))
    refined = evm_bounds(reg, json.loads(read('evm-receivers', 'records.json')))
    stats, exports = {}, []
    groups = {lane: [] for lane in INDIRECT}
    for original, packet in INDIRECT.items():
        data = json.loads(read(packet, 'records.json'))
        require(data['target_sha256'] == edges.SHA, 'different indirect target')
        for site in data['sites']:
            current = 'dependency' if site['start'] == '0x51eb190' else original
            groups[current].append(site)
    for lane, sites in groups.items():
        targets, classes, imports, cells = set(), Counter(), Counter(), 0
        for site in sorted(sites, key=lambda r: address(r['pc'])):
            k = (lane, site['pc'])
            require(k in live, 'unrecorded or duplicate indirect transfer')
            tag, count = transfer(reg, live.pop(k), site)
            if k in refined:
                start, method, new_tag, targets_here = refined.pop(k)
                require((site['start'], site['mechanism'], tag, count) == (start, method, 'open', 0),
                        'receiver refinement on wrong call')
                site = dict(site, targets=targets_here)
                tag = new_tag
            classes[tag] += 1
            cells += count
            if tag in ('fixed', 'bounded'):
                targets.update(map(address, site['targets']))
            imports.update(site['target_symbols'])
            exports.append((lane, site['start'], site['pc'], tag, site['mechanism'], count,
                            ','.join(site['targets'] + site['target_symbols']) if not count else '-'))
        outcomes = edges.outcomes(reg, targets)
        require('unregistered' not in outcomes, 'indirect FDE not covered')
        stats[lane] = dict(sites=sum(classes.values()), cases=cells, classes=dict(sorted(classes.items())),
                           distinct_function_targets=outcomes, imported_calls=dict(sorted(imports.items())))
    require(not live and not refined, 'missing transfer')
    return stats, edges.rows(('lane', 'start', 'pc', 'kind', 'method', 'cells', 'targets'), exports)


def mapped(reg):
    """Compare the original 176 complete extents without absorbing their other owners."""
    root = HERE.parent / 'RE-009-node115-storage-mapped-inventory'
    scope = HERE.parent / 'RE-009-node115-storage-4of4-dec24-scope-reconciliation'
    initial = unique(table((root / 'inventory.tsv').read_text()), lambda row: row['start'])
    rows = unique((r for r in table((scope / 'reconcile.tsv').read_text()) if r['mapped'] == 'yes'),
                  lambda row: row['start'])
    require(len(initial) == 176 and initial.keys() == rows.keys(), 'mapped census')
    exports, totals = [], Counter()
    for key in sorted(initial, key=address):
        a, row = address(key), rows[key]
        if a in edges.FORMER:
            require(row['counted'] != 'yes' and row['registry_owner'] in ('foundation', 'abci'), 'moved owner ' + key)
            row = dict(row, counted='yes', registry_owner='storage')
        state, size, owner, masked, raw = reg.function(a)
        require(state in ('equal', 'normalized') and owner == row['registry_owner'] and
                size == int(row['bytes']) == int(initial[key]['size']) and
                a + size == address(initial[key]['end']), 'mapped extent or owner ' + key)
        require((row['counted'] == 'yes') == (owner == 'storage'), 'mapped promotion ' + key)
        current = reg.code[a]
        exports.append((key, size, row['counted'], owner, state, raw, masked, current['id']))
        totals.update({'functions': 1, 'shared_storage': int(owner == 'storage'), state: 1,
                       'bytes': size, 'raw_equal_bytes': raw, 'relocation_bytes': masked})
    return dict(totals), edges.rows(('start', 'bytes', 'counted', 'owner', 'comparison',
                                    'raw_equal_bytes', 'relocation_bytes', 'id'), exports)


def controls(reg, graph, profiles):
    checks = []

    def reject(name, func, *args):
        try:
            func(*args)
        except ValueError:
            checks.append(name)
            return
        raise ValueError('accepted ' + name)

    first = compiler_operands(graph)
    fields = unique(map(json.loads, read('relocation-review', 'fields.jsonl').splitlines()),
                    lambda r: (r['window'], r['offset']))
    refs = {(r['start'], f['offset']): f for r in profiles for f in r['fields']}
    k = next(i for i in fields if fields[i]['section'] == '.got' and refs[i]['to'].startswith('0x'))
    edge, ref, meta = first[k], refs[k], fields[k]
    equation(edge, ref, meta, reg.elf)
    reject('missing field', equation, edge, ref, None, reg.elf)
    for key in ('delta', 'offset', 'kind'):
        reject('referent ' + key, equation, edge, dict(ref, **{key: ref[key] + 1}), meta, reg.elf)
    for key in ('disp32', 'kind', 'addend', 'size'):
        reject('compiler ' + key, equation, edge, ref, dict(meta, **{key: meta[key] + 1}), reg.elf)
    reject('different loader', equation, edge, ref, dict(meta, final='0x0'), reg.elf)
    k = min(SELF)
    reject('false RELA', equation, first[k], refs[k], meta, reg.elf)
    for a, (_, init, _) in CELLS.items():
        if init is None:
            continue
        before = reg.elf.dyn[a]
        try:
            reg.elf.dyn[a] = (8, init + 1)
            reject('initializer ' + hex(a), cell, reg, a)
        finally:
            reg.elf.dyn[a] = before
    dup = json.loads((HERE / 'overlaps.json').read_bytes())
    shared = next(r for r in dup if r['kept_offset'])
    reject('overlap position', same_source, reg, dict(shared, kept_offset=0))
    reject('overlap digest', same_source, reg, dict(shared, sha256='0'*64))
    shared = next(r for r in dup if r['slots'])
    reject('dropped pointer', same_source, reg, dict(shared, slots=shared['slots'] - 1))
    wave = json.loads((HERE / 'wave32.json').read_bytes())
    shared = next(r for r in wave if r['kept_size'] < r['size'])
    reject('unwind extent', unwind_source, reg, dict(shared, kept_size=shared['size']))
    reject('unwind label', unwind_source, reg, dict(shared, kept='other'))
    reject('unwind trailer', unwind_source, reg, dict(shared, sha256='0'*64))
    moved = dict(shared['corroboration'], component='other')
    reject('unwind owner', unwind_source, reg, dict(shared, corroboration=moved))
    wave = json.loads((HERE / 'wave33.json').read_bytes())
    pair = next(r for r in wave if r['kept_offset'])
    reject('split record offset', same_source, reg, dict(pair, kept_offset=0))
    reject('combined extent', same_source, reg, dict(pair, kept_size=pair['size']))
    other = next(r for r in wave if r['corroboration']['section'] == '.rodata')
    moved = dict(other['corroboration'], dependency='rust-alloc')
    reject('constant owner', same_source, reg, dict(other, corroboration=moved))
    wave = json.loads((HERE / 'wave38.json').read_bytes())
    changed = next(r for r in wave if r['owners'][0] != r['owners'][1])
    reject('swapped attributions', shared_data, reg, dict(changed, owners=changed['owners'][::-1]))
    moved = dict(changed['corroboration'], component='other')
    reject('discarded former owner', shared_data, reg, dict(changed, corroboration=moved))
    pointers = next(r for r in wave if r['slots'])
    reject('dropped corroborated pointer', shared_data, reg, dict(pointers, slots=pointers['slots']-1))
    reject('owner override in old wave', same_source, reg, changed)
    wave = json.loads((HERE / 'wave45.json').read_bytes())
    group = {}
    for entry in wave:
        base, span = same_source(reg, entry)
        group.setdefault(base, set()).update(span)
    additional_spans(reg, group)
    for label, pos in [('index neighbour', 0xbe2c5c), ('FDE neighbour', 0xd78268),
                       ('LSDA alignment', 0x21e1a6), ('omitted local byte', 0x4402cd)]:
        altered = deepcopy(group)
        altered[reg.covering(pos)].symmetric_difference_update({pos})
        reject(label, additional_spans, reg, altered)
    wave = json.loads((HERE / 'wave46.json').read_bytes())
    padded = next(r for r in wave if r['size'] != r['kept_size'])
    reject('changed unwind extent', shared_unwind, reg, dict(padded, kept_size=padded['size']))
    changed_owner = next(r for r in wave if r['owners'][0] != r['owners'][1])
    reject('changed unwind owner', shared_unwind, reg, dict(changed_owner, owners=changed_owner['owners'][::-1]))
    evidence = json.loads(read('evm-receivers', 'records.json'))
    changed = deepcopy(evidence)
    changed['reader']['successful_tables']['positive'].pop()
    reject('missing parity', evm_bounds, reg, changed)
    changed = deepcopy(evidence)
    tab = changed['linked']['tables']['0x64040c0']
    tab['drop'] = tab['methods'][4] = '0x161bce0'
    reject('substituted decoder drop', evm_bounds, reg, changed)
    changed = deepcopy(evidence)
    changed['decoder']['lengths']['0x38dc95d'] = 'positive'
    reject('unconstrained clone', evm_bounds, reg, changed)
    for lane, packet in INDIRECT.items():
        sites = json.loads(read(packet, 'records.json'))['sites']
        switch = deepcopy(next(s for s in sites if s['classification'] == 'table'))
        e = switch['evidence']
        order = e.get('cases', e.get('arms'))
        order[0] = hex(address(order[0]) + 1)
        reject(lane + ' arm', jump_table, reg, switch)
        site = next(s for s in sites if s['mechanism'] == 'got_register' and s['targets'])
        x = next(r for r in table(graph['indirect.tsv']) if r['pc'] == site['pc'])
        reject(lane + ' owner', transfer, reg, dict(x, start='0x0'), site)
        reject(lane + ' GOT', transfer, reg, x, dict(site, targets=['0x1']))
        reject(lane + ' open set', transfer, reg, x, dict(site, classification='dynamic'))
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, pending, profiles, records = review.review()
    generated = {'review.json': json.dumps(report, indent=2, sort_keys=True) + '\n', 'remaining.tsv': pending,
                 'profiles.tsv': profiles}
    reg = edges.Registry(edges.Elf())
    graph = edges.Audit(reg).render()
    for name, text in (generated | graph).items():
        require((HERE / name).read_text() == text, 'stale prerequisite ' + name)
    primary, tables = direct(reg, graph, records)
    require(primary['kinds'] == {k: n for k, n in report['expanded']['classes'].items() if n},
            'class totals')
    computed, sites = indirect(reg, graph)
    shared = duplicates(reg)
    historical, tables['mapped.tsv'] = mapped(reg)
    rejected = controls(reg, graph, records)
    output = dict(target=edges.SHA, direct=primary, indirect=computed, shared=shared,
                  mapped=historical, controls=rejected)
    tables.update({'bindings.json': json.dumps(output, indent=2, sort_keys=True) + '\n', 'sites.tsv': sites})
    for name, text in tables.items():
        if args.write:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, name + ' differs')
        print(digest(text.encode()), name)
    print('direct', primary['fields'], primary['bases'], primary['kinds'])
    for lane in computed:
        print(lane, computed[lane])
    print('shared', shared)
    print('mapped', historical)
    print('rejected', len(rejected))


if __name__ == '__main__':
    main()
