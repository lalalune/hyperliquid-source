"""RE-007 #3920. Check both MainOrHip3 MessagePack readers and the shared JSON reader."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
SINGLE = HERE.parent / 'RE-007-i3920-main-hip3-single'
R = runpy.run_path(str(SINGLE / 'replay.py'))
from tree import bp, digest, read, require

FLOW, NODE, J = R['FLOW'], R['SHA'], R['START']
fields, base, flipped = R['fields'], R['base'], R['flipped']
LOW, HIGH, N = 0x1c31270, 0x4ae7bd0, 12322
VISIT = {LOW: 0x1865570, HIGH: 0x48398b0}
OPTION = {LOW: 0x22a3a80, HIGH: 0x4d42b50}


def reader(image):
    (name, pc), = [(name, s['st_value']) for name, items in image.symbols.items() for s in items
                   if s['st_size'] == N and all(token in name for token in
                                                ('MainOrHip3', 'visit_enums_', 'ReadRefReader', 'any_inner'))]
    return name, pc


def pins(node, old, va):
    rows = {}
    for p, (offset, i, addr, dest, role) in zip(old['field_pairs'], node.bindings['edges'][str(va)], strict=True):
        require((offset, i, addr) == (p['offset'], p['target_offset'], p['target_base']), 'prior binding')
        require(i not in rows and dest == (node.rel[addr] if p['kind'] == 9 and role != 'import' else addr),
                'prior destination')
        if role in ('gap', 'qualified'):
            role = 'code'
        rows[i] = p['kind'], p['addend'], addr, dest, role
    require(len(rows) == 175 and rows[5309][3] == VISIT[va] and rows[9371][3] == OPTION[va], 'prior visitor')
    return rows


def cases(obj, sec, table, starts):
    require(table.data() == bytes(2016) and starts == [0, 900, 972, 1872, 1988], 'five RMP switches')
    labels = []
    for r, target in fields(obj, table):
        i = r['offset']
        require(r['kind'] == 2 and r['symbol_offset'] == 0 and target.name == sec.name and
                i == len(labels) * 4, 'section-relative table label')
        labels.append(r['addend'] - i + max(s for s in starts if s <= i))
    require(len(labels) * 4 == table.data_size, 'complete switch')
    return labels


def switches(elf, start, pos, starts, labels):
    data = read(elf, pos, len(labels)*4, '.rodata')
    encoded = b''.join(struct.pack('<i', start + v - pos - max(s for s in starts if s <= 4 * j))
                       for j, v in enumerate(labels))
    require(encoded == data, 'switch placement')
    for i, end in zip(starts, starts[1:] + [len(data)], strict=True):
        require(len(set(labels[i//4:end//4])) > 1 and flipped(data, i) != encoded, 'bad table control')


def analyze(node, image, va, old):
    name, pc = R['reader'](image) if va == J else reader(image)
    item, obj, sec, rel, final, cmp, eh = R['check_function'](node, image, va, pc, name)
    source = sec.data()
    expected = pins(node, old, va) if va != J else node.edges
    helpers, constants, bound, bodies, tables = {}, {}, {}, {}, {}
    option = {}

    def helper(address, local, symbol):
        key = hex(address)
        identity = local, R['function_name'](symbol)
        require(bound.setdefault(address, identity) == identity, ('callee identity', key))
        if key in helpers:
            return
        rec, _, _, links, placed, comparison, unwind = R['check_function'](node, image, address, local, symbol)
        if address in OPTION.values():
            earlier = node.bindings['options'][str(address)]
            require(rec['size'] == 241 and rec['source_sha256'] == earlier['source_sha256'] and
                    'Hip3StarState' in symbol and 'Option' in symbol, 'direct Option body')
            require([(r['offset'], r['kind'], r['addend']) for r, _ in links] == [(83, 2, -4), (158, 4, -4)],
                    'option references')
            option.update(relocations=R['normalized'](r for r, _ in links), comparison=comparison,
                          unwind=unwind, descriptor=earlier['descriptor'], inner=earlier['inner'])
        helpers[key] = rec
        bodies[address] = links, placed, local

    for r, part in rel:
        i = r['offset']
        k, add, addr, dest, role = expected[i]
        require((r['kind'], r['addend']) == (k, add), 'field identity')
        r.update(target_base=addr, target_destination=dest)
        linked = base(final, pc, r)
        if role == 'switch':
            require(k == 2 and part.name.startswith('.rodata._') and addr == old['table_base'], 'table')
            if va == J:
                labels = [q['addend']-q['offset'] for q, _ in fields(obj, part)]
                R['switch'](image.elf, pc, linked, labels)
            else:
                labels = cases(obj, sec, part, old['table_starts'])
                switches(image.elf, pc, linked, old['table_starts'], labels)
            require(labels == [j for _, j in old['entries']] and
                    tables.setdefault(linked, labels) == labels, 'table linkage')
        elif role == 'import':
            R['check_import'](image.elf, image.imports, linked, r)
        elif role == 'data':
            value = R['data_value'](node, image, addr, linked, obj, r, part, helper)
            require(constants.setdefault(hex(addr), value) == value and
                    {key: val for key, val in node.bindings['data'][str(addr)].items() if key != 'method'} == value,
                    ('constant', hex(addr)))
        else:
            helper(dest, image.rel[linked] if k == 9 else linked, r['symbol'])

    require(len(tables) == 1 and len(rel) == 175, 'reader edge inventory')
    require(len(bound) == len({pc for pc, _ in bound.values()}) == (40 if va == J else 45), 'distinct placements')
    if va == J:
        R['follow_shared_edges'](node, image, bound, {a: (r, f) for a, (r, f, _) in bodies.items()},
                                 constants, helpers)
    else:
        follow(node, image, bound, bodies, constants, helpers)
        # A second deserialize_option symbol on this type is also present.
        # The caller must select the 241-byte body, including at equal fixed bytes.
        other, = [s for n, group in image.symbols.items() for s in group if s['st_size'] == 238 and
                  all(t in n for t in ('deserialize_option', 'Hip3StarState', 'ReadRefReader'))]
        r, = [r for r, _ in rel if r['offset'] == 9371]
        diverted = bytearray(final)
        struct.pack_into('<i', diverted, 9371, other['st_value'] - pc - 9375)
        require(bp.compare(source, diverted, [r for r, _ in rel])['relocation_qualified']
                and base(diverted, pc, r) == other['st_value'] != base(final, pc, r) == bound[OPTION[va]][0],
                'alternate Option symbol')
        print(hex(va), 'redirect to 238-byte Option passes masking, fails destination check')
    rec = dict(start=va, end=item['frame']['end'], symbol=item['symbol'], source_offset=0,
               source_body_sha256=digest(source), target_body_sha256=item['target_sha256'], frame=item['frame'],
               comparison=cmp, unwind=eh, relocations=R['normalized'](r for r, _ in rel),
               destinations=next(iter(tables.values())), constants=constants, helpers=helpers, option=option)
    return source, rec


def follow(node, image, bound, bodies, constants, helpers):
    """Verify all helper edges staying within this set, including the Option reader."""
    for address, (links, placed, pc) in bodies.items():
        if address in R['JEM']:
            helpers[hex(address)]['references'] = {'native': len(links)}
            continue
        target = read(node.elf, address, len(placed), '.text')
        counts = Counter()
        for r, _ in links:
            k = r['kind']
            if k == 22:
                counts['TLS'] += 1
                continue
            dst, got = base(target, address, r), base(placed, pc, r)
            if dst == 0x63f0a50 or (dst, 6) in node.imports:
                R['check_import'](node.elf, node.imports, dst, r)
                R['check_import'](image.elf, image.imports, got, r)
                counts['import'] += 1
                continue
            if k == 9:
                dst, got = node.rel[dst], image.rel[got]
            if dst in bound:
                require(bound[dst][0] == got, ('shared call', hex(address), r['offset'], hex(dst)))
                counts['shared code'] += 1
            elif hex(dst) in constants:
                val = constants[hex(dst)]
                region = '.rodata' if 'literal' in val else '.data.rel.ro'
                buf = bytes.fromhex(val.get('literal') or val['raw'])
                require(read(image.elf, got, len(buf), region) == buf, 'shared constant')
                if 'pointer' in val:
                    linked = image.rel[got + val['pointer']]
                    if 'payload' in val:
                        data = bytes.fromhex(val['payload'])
                        require(read(image.elf, linked, len(data), '.rodata') == data, 'shared payload')
                    else:
                        require(linked == bound[val['destination']][0], 'shared method')
                counts['shared data'] += 1
            else:
                counts['outer code' if dst in node.frames else 'outer data'] += 1
        helpers[hex(address)]['references'] = dict(counts)


def check_flow(rec, source, target, sites):
    rows = {r['offset']: r for r in rec['relocations']}
    labels = rec['destinations']
    pairs, refs, inverted, jumps = FLOW['align'](source, target, rows, [(v, v) for v in labels], sites, sites)
    require(len(pairs) == 2078 and all(i == j for i, j in pairs.items()) and not inverted and
            len(refs) == 175 and all(i == j for i, j in refs.items()) and
            len(jumps[0]) == 151 and jumps[0] == jumps[1], 'position-preserving CFG')
    code = FLOW['decode'](source)
    calls = {i: op.op_str for i, op in code.items() if op.mnemonic == 'call'}
    direct = {i for i, dst in calls.items() if dst.startswith('0x')}
    got = {i for i, dst in calls.items() if 'rip' in dst}
    registers = {i: op for i, op in calls.items() if i not in direct | got}
    require(len(code) == 2229 and len(direct) == 74 and len(got) == 30 and
            all(rows[pc+1]['kind'] == 4 for pc in direct) and all(rows[pc+2]['kind'] == 9 for pc in got),
            'direct and GOT calls')
    require(registers == {0x9d8: 'r13', 0x9ff: 'r13'} and source[0x9d1:0x9d4].hex() == '4c8b2d' and
            rows[0x9d4]['symbol'] == 'memcpy' and rows[0x9e2]['target_destination'] == 0x6355830 and
            all('r13' not in op.op_str for i, op in code.items() if 0x9d8 < i < 0x9ff) and
            {i for i in calls if 0x9d8 < i < 0x9ff} == {0x9e0}, 'schema copies and allocation')
    indirect = {i: op.op_str for i, op in code.items() if op.mnemonic == 'jmp' and not op.op_str.startswith('0x')}
    require(indirect == {0xac: 'r8', 0xfa: 'rdi', 0x3ce: 'rax', 0x408: 'rax', 0xc89: 'rcx'}
            and set(labels) <= code.keys(), 'switch labels')
    pads = {p for _, _, p, _ in sites if p}
    require(len(pads) == 29 and len(sites) == 57 and pads <= code.keys(), 'cleanup pads')
    for i in pads | {0, 0x487, 0x9e9, 0x2f0, 0x875}:
        require(not bp.compare(source, flipped(target, i), list(rows.values()))['relocation_qualified'],
                ('fixed mutation', i))


def check_captured(node, rec, b, old):
    va = rec['start']
    f = node.frames[va]
    t = read(node.elf, va, N, '.text')
    require(f == old['frame'] == rec['frame'] and f['end'] == rec['end'] == va + N and
            rec['source_offset'] == 0 and digest(b) == rec['source_body_sha256'] and
            digest(t) == old['target_sha256'] == rec['target_body_sha256'], 'reader and full FDE')
    rows = rec['relocations']
    cmp = bp.compare(b, t, rows)
    require(cmp == rec['comparison'] and cmp['relocation_qualified'] and
            (cmp['raw_equal_bytes'], cmp['non_relocation_bytes']) == (11647, 11622) and
            Counter(r['kind'] for r in rows) == {2: 70, 4: 74, 9: 31}, 'reader comparison')
    prior = pins(node, old, va)
    placed = bytearray(b)
    helpers = set()
    table_starts, roles = [], Counter()
    for j, r in enumerate(rows):
        i = r['offset']
        k, add, addr, dest, role = prior.pop(i)
        require(r['width'] == 4 and r['kind'] == k and r['addend'] == add and b[i:i+4] == bytes(4)
                and base(t, va, r) == addr == r['target_base'] and dest == r['target_destination'], 'RELA')
        struct.pack_into('<i', placed, i, addr + add - va - i)
        require(not bp.compare(b, t, rows[:j]+rows[j+1:])['relocation_qualified'], 'missing field')
        changed = flipped(t, i)
        require(bp.compare(b, changed, rows)['relocation_qualified'] and base(changed, va, r) != addr,
                'masked displacement control')
        roles[role] += 1
        if role == 'switch':
            require(k == 2 and addr == old['table_base'], 'table reference')
            table_starts.append(add + 4)
        elif role == 'import':
            R['check_import'](node.elf, node.imports, addr, r)
        elif role == 'data':
            val = rec['constants'][hex(addr)]
            require(val == {k: v for k, v in node.bindings['data'][str(addr)].items() if k != 'method'},
                    'descriptor in prior link')
            if 'literal' in val:
                literal = bytes.fromhex(val['literal'])
                require(read(node.elf, addr, len(literal), '.rodata') == literal, 'literal')
            else:
                buf, d = bytes.fromhex(val['raw']), val['destination']
                require(read(node.elf, addr, len(buf), '.data.rel.ro') == buf and
                        node.rel[addr+val['pointer']] == d, 'constant pointer')
                if 'payload' in val:
                    payload = bytes.fromhex(val['payload'])
                    require(read(node.elf, d, len(payload), '.rodata') == payload, 'payload')
                else:
                    helpers.add(d)
        else:
            helpers.add(dest)
    require(not prior and placed == t and roles == {'code': 108, 'switch': 5, 'data': 56, 'import': 6}
            and len(rec['constants']) == 19 and len(helpers) == len(rec['helpers']) == 45, 'placement')
    require(sorted(table_starts) == old['table_starts'] and rec['destinations'] == [y for _, y in old['entries']],
            'table starts')
    switches(node.elf, va, old['table_base'], old['table_starts'], rec['destinations'])
    for dst in helpers:
        h = rec['helpers'][hex(dst)]
        n = node.frames[dst]['end'] - dst
        require(h['frame'] == node.frames[dst] and h['size'] == n and
                digest(read(node.elf, dst, n, '.text')) == h['target_sha256'], 'reached FDE')
    option, earlier = rec['option'], node.bindings['options'][str(OPTION[va])]
    callee = rec['helpers'][hex(OPTION[va])]
    body = read(node.elf, OPTION[va], 241, '.text')
    require(callee['size'] == 241 and callee['source_sha256'] == earlier['source_sha256']
            and earlier['comparison'] == option['comparison'] and
            option['descriptor'] == earlier['descriptor'] == R['resolve'](body, OPTION[va], 83)
            and option['inner'] == earlier['inner'] == R['resolve'](body, OPTION[va], 158)
            and bytes.fromhex(rec['constants'][hex(option['descriptor'])]['payload']) == b'failed to fill whole buffer'
            and rec['helpers'][hex(option['inner'])]['size'] == 5519, 'direct Option placement')
    call, = [r for r in rows if r['offset'] == 9371]
    require(call['kind'] == 4 and call['symbol'].removeprefix('.text.') == callee['symbol'] and
            t[9370] == 0xe8 and R['resolve'](t, va, 9371) == OPTION[va], 'direct Option call')
    summary = sum((Counter(h['references']) for h in rec['helpers'].values()), Counter())
    require(summary == {'shared code': 309, 'shared data': 155, 'import': 29, 'TLS': 3, 'native': 8,
                        'outer code': 210, 'outer data': 133}, 'helper references')
    u, v, lsda = map(bytes.fromhex, rec['unwind'])
    require(len(u) == len(v) == 84 and u[12:17] == v[12:17] and u[21:] == v[21:] and
            v == read(node.elf, f['fde'], 84, '.eh_frame') and len(lsda) == 356 and
            lsda == read(node.elf, f['lsda'], 356, '.gcc_except_table'), 'CFI and LSDA')
    sites = FLOW['sites'](lsda)
    require([list(s) for s in sites] == old['target_ranges'], 'prior unwind')
    check_flow(rec, b, t, sites)
    caller, i = old['incoming']
    branch = read(node.elf, caller, i+4, '.text')
    require(i == 268 and branch[i-1] == 0xe8 and R['resolve'](branch, caller, i) == va and
            R['resolve'](flipped(branch, i), caller, i) != va, 'incoming call')
    sibling = HIGH if va == LOW else LOW
    swapped = bytearray(t)
    struct.pack_into('<i', swapped, 5309, VISIT[sibling] - va - 5313)
    require(bp.compare(b, swapped, rows)['relocation_qualified'] and swapped != placed and
            R['resolve'](swapped, va, 5309) == VISIT[sibling] != VISIT[va], 'swapped visitor')
    print(hex(caller), '+268 ->', hex(va), hex(f['end']), 'raw 11647/12322 fixed 11622/11622 placed 12322/12322')
    print('175 RELA fields, 70 PC32, 74 PLT32, 31 GOTPCREL, 19 constants, 5 tables, 504 entries')
    print('FDE', hex(f['fde']), 'CIE', hex(f['cie']), 'LSDA', hex(f['lsda']), '356 bytes, 57 regions, 29 pads')
    print('visit_seq', hex(VISIT[va]), rec['helpers'][hex(VISIT[va])]['size'], 'bytes, Option',
          hex(OPTION[va]), '241 bytes, direct to inner', hex(option['inner']))
    print('45 reached helpers, raw/size/fixed/fields',
          [sum(h[k] for h in rec['helpers'].values()) for k in ('raw', 'size', 'fixed', 'fields')])
    print('helper references', dict(sorted(summary.items())))


def negative(node, directory, prior):
    image = R['Image'](directory)
    name, pc = reader(image)
    obj, sec, _ = image.get(pc, name)
    src = sec.data()
    rows = [r for r, _ in fields(obj, sec)]
    lsda = obj.get_section_by_name('.gcc_except_table.' + name).data()
    for va, count in ((LOW, 1893), (HIGH, 1892)):
        old = prior[str(va)]
        result = bp.compare(src, read(node.elf, va, N, '.text'), rows)
        require(digest(src) == old['source_sha256'] and result == old['comparison'] and
                len(result['non_relocation_difference_offsets']) == count and
                lsda != read(node.elf, old['frame']['lsda'], len(lsda), '.gcc_except_table'), 'weight control')
        print('control 2000:1', hex(va), count, 'fixed differences and changed LSDA')
    return dict(source_sha256=digest(src), lsda_sha256=digest(lsda))


def collect(node, prior, low, high, control):
    def source_pins(folder):
        rows = R['source_pins'](folder)
        path = 'rmp-serde/src/decode.rs'
        rows[path] = digest((folder / path).read_bytes())
        return rows
    inputs = source_pins(low)
    require(inputs == source_pins(high) == source_pins(control), 'identical sources')
    bad = negative(node, control, prior)
    records = []
    shared = None
    for va, folder in ((LOW, low), (HIGH, high)):
        image = R['Image'](folder)
        b, rec = analyze(node, image, va, prior[str(va)])
        require(shared is None or shared == b, 'shared reader bytes')
        shared = b
        records.append(rec)
    # Cross-check the separate JSON FDE and its first-level helpers in the
    # same 24-unit image. No new credit is taken for that reader.
    src, joint = analyze(node, image, J, prior[str(J)])
    other = json.loads((SINGLE / 'census.json').read_text())
    expected, = other['records']
    require(src == (SINGLE / 'bodies.bin').read_bytes() and joint['comparison'] == expected['comparison']
            and set(joint['helpers']) == set(other['helpers']), 'joint JSON reader')
    for addr, h in joint['helpers'].items():
        for key in ('frame', 'source_sha256', 'target_sha256', 'raw', 'fixed', 'size', 'fields', 'references'):
            require(h[key] == other['helpers'][addr][key], ('JSON helper', addr, key))
    print('24-unit image also matches JSON', hex(J), '8281 bytes and 40 helpers', digest(src))
    doc = dict(target_sha256=NODE, pins=R['PINS'], inputs=inputs, control=bad, records=records,
               json_body_sha256=digest(src), json_census_sha256=digest((SINGLE / 'census.json').read_bytes()))
    return doc, shared


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', nargs=3, type=Path, metavar=('LOW', 'HIGH', 'CONTROL'))
    parser.add_argument('--write', type=Path)
    args = parser.parse_args()
    node = R['Target']()
    print('node #115', NODE)
    prior = json.loads((FLOW['HERE'] / 'flow.json').read_text())['records']
    if args.build:
        doc, body = collect(node, prior, *args.build)
    else:
        require(not args.write, 'regeneration requires fresh builds')
        doc, body = json.loads((HERE / 'census.json').read_text()), (HERE / 'bodies.bin').read_bytes()
    require(doc['target_sha256'] == NODE and doc['pins'] == R['PINS'] and len(body) == N and
            doc['json_body_sha256'] == digest((SINGLE / 'bodies.bin').read_bytes()) and
            doc['json_census_sha256'] == digest((SINGLE / 'census.json').read_bytes()), 'source pins')
    low, high = doc['records']
    for va, rec in ((LOW, low), (HIGH, high)):
        require(rec['start'] == va, 'record address')
        check_captured(node, rec, body, prior[str(va)])
    require(sum(x['target_base'] != y['target_base'] for x, y in
                zip(low['relocations'], high['relocations'], strict=True)) == 131, 'different bindings')
    print('131 distinct base choices, 2229 instructions per copy, no reordered branches or landing pads')
    print('controls passed: omitted fields, masked displacements, visitor swap, incoming call, pads, switches')
    encoded = (json.dumps(doc, separators=(',', ':'), sort_keys=True) + '\n').encode()
    if args.write:
        args.write.mkdir(parents=True, exist_ok=True)
        (args.write / 'bodies.bin').write_bytes(body)
        (args.write / 'census.json').write_bytes(encoded)
    else:
        require(body == (HERE / 'bodies.bin').read_bytes() and encoded == (HERE / 'census.json').read_bytes(),
                'stale source body or report')
    print('body', digest(body), 'census', digest(encoded))


if __name__ == '__main__':
    main()
