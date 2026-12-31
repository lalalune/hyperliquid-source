"""RE-008 #3926. Static Rust writer cleanup reached from the validator counters."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
previous = runpy.run_path('research/work-items/RE-008-i3926-validator-create-595e810/census.py')
uw, base, require, compare, digest, symbol = (previous[k] for k in
    ('uw', 'base', 'require', 'compare', 'digest', 'symbol'))
functions = previous['prior']['functions']
WINDOW_PREFIX = 'node115-re008-validator-writer-'
DAILY, STREAM, TOKEN, BUFFER = 0x59538f0, 0x5951600, 0x5954530, 0x5945ed0
FREE, CLOSE, PANIC, RELEASE, RESUME = 0x64df4a0, 0x64dfe78, 0x64df4c0, 0x64e10a0, 0x63f0a50
OPEN, FLUSH, ERROR, DROP = 0x14c3950, 0x1533e80, 0x14c4d00, 0x582c410
SLOTS = {FREE: 0x635de30, PANIC: 0x1680cab, RELEASE: 0x1570bf0}
NAMES = {
    DAILY: 'node..daily_liner..DailyLiner', STREAM: 'node..record_writer..RecordWriter',
    TOKEN: 'drop_in_place$LT$node115_base..registration..Registration',
    BUFFER: 'Option$LT$std..io..buffered..bufwriter..BufWriter$LT$std..fs..File',
    OPEN: 'liner5Liner6writer', FLUSH: 'BufWriter$LT$W$GT$9flush_buf',
    ERROR: 'drop_in_place$LT$std..io..error..Error', DROP: 'BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop',
    FREE: '_rjem_sdallocx', CLOSE: 'close', PANIC: 'panic_in_cleanup',
    RELEASE: 'registration..Registration$u20$as$u20$core..ops..drop..Drop', RESUME: '_Unwind_Resume',
}
RULES = {
    DAILY: (163, [STREAM, FREE, RELEASE, FREE, FREE, TOKEN, PANIC, FREE, RESUME]),
    STREAM: (213, [OPEN, FLUSH, ERROR, DROP, FREE, CLOSE, FREE, FREE, CLOSE, BUFFER, FREE, RESUME, PANIC]),
    TOKEN: (79, [RELEASE, FREE, FREE, RESUME]),
    BUFFER: (103, [DROP, FREE, CLOSE, FREE, CLOSE, RESUME]),
}
ALT, OPTIONAL, GUARD, FILE = 0x5635ef0, 0x563a7f0, 0x5638da0, 0x5622490
NAMES.update({ALT: NAMES[DAILY], OPTIONAL: 'Option$LT$node..record_writer..RecordWriter',
              GUARD: NAMES[TOKEN], FILE: NAMES[BUFFER]})
OTHER = {
    ALT: (161, [OPTIONAL, FREE, RELEASE, FREE, FREE, RESUME, FREE, GUARD, RESUME, PANIC]),
    OPTIONAL: (228, [FILE if edge == BUFFER else edge for edge in RULES[STREAM][1]]),
    GUARD: RULES[TOKEN],
    FILE: RULES[BUFFER],
}
LABELS = {OPTIONAL: 'optional RecordWriter cleanup'}


def anchors(node, im):
    print('Linux x86-64 node #115', base['SHA'])
    base['check_resume'](node, RESUME)
    for slot, dest in SLOTS.items():
        require(node.slots[slot] == hex(dest), slot)
        print('RELATIVE', hex(slot), hex(dest))
    elf = ELFFile(BytesIO(node.data))
    rel, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == CLOSE]
    require(rel['r_info_type'] == 6 and rel['r_addend'] == 0 and
            elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name == 'close', 'close')
    print('GLOB_DAT', hex(CLOSE), 'close')
    # Use a third cleanup family to select the shared BufWriter drop.
    rpc = 0x5b0b790
    require(len(im.body(rpc)) == 103 and im.body(rpc)[0x16] == 0xe8, rpc)
    predicted = im.operand(rpc, 0x17)
    require(predicted == DROP and len(im.body(predicted)) == 442, 'RPC witness')
    print('RPC buffer drop', hex(rpc), hex(predicted), digest(im.body(predicted)))
    for start, site, dest in [(0x567bc40, 0x567bcd6, ALT), (ALT, 0x5635efc, OPTIONAL),
                              (ALT, 0x5635f7e, GUARD), (OPTIONAL, 0x563a8ad, FILE),
                              (0x595f2e0, 0x595f38c, 0x595e810), (0x595f2e0, 0x595f3da, 0x595e810),
                              (0x595e810, 0x595ebeb, 0x594e400), (0x594e400, 0x594e521, DAILY),
                              (0x594e400, 0x594e590, DAILY), (DAILY, 0x5953904, STREAM),
                              (DAILY, 0x5953967, TOKEN), (STREAM, 0x59516ae, BUFFER)]:
        offset = site-start
        require(im.body(start)[offset] == 0xe8 and im.operand(start, offset+1) == dest, site)
        print('caller', hex(start), hex(site), im.at(site, 5).hex(), hex(dest))


def controls(raw, original, fields, va, placed):
    for pos in range(len(raw)):
        bad = bytearray(original)
        bad[pos] ^= 1
        aligned = compare(raw, bad, fields)['relocation_qualified']
        inside = any(f['offset'] <= pos < f['offset']+4 for f in fields)
        require(aligned == inside and placed != bad, pos)
    for bad in (raw[:-1], raw+b'\0'):
        try:
            compare(bad, original, fields)
        except ValueError:
            continue
        raise ValueError('extent control')
    print('rejected', hex(va), len(raw), 'bit flips and both extent mutations')


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    anchors(node, im)
    raw, rows = family(node, im, path, 'probe', RULES)
    other, extra = family(node, im, path, 'optional', OTHER)
    for row in extra:
        row['source_offset'] += len(raw)
    for a, b in zip(rows[2:], extra[2:], strict=True):
        require(a['source_body_sha256'] == b['source_body_sha256'], 'shared cleanup')
    return raw+other, dict(target_sha256=base['SHA'], records=rows+extra)


def family(node, im, path, kind_name, rules):
    print('build', kind_name)
    funcs = functions(path/kind_name)
    linked = uw.Image((path/kind_name/'node').read_bytes())
    symtab = ELFFile(BytesIO(linked.data)).get_section_by_name('.symtab')
    names, calls = {}, {}
    for va in rules:
        names[va], = [s for s in funcs if 'drop_in_place' in s and NAMES[va] in s]
    bodies, records = b'', []
    for va, (size, edges) in rules.items():
        name = names[va]
        obj, sec, n = funcs[name]
        raw, original = obj.section(sec), im.body(va)
        addr = linked.symbols[name]
        actual = linked.body(addr, n)
        frame = node.frame(va)
        require(len(raw) == len(original) == n == frame['range'] == size, name)
        status = [uw.cause(f, frame) for f in (obj.frame(sec, 0), linked.frame(addr))]
        print(hex(va), hex(va+size), name, digest(raw), digest(original))
        print('unwind', status, digest(frame['cie']), frame['cfa'].hex(), frame['lsda'].hex(), frame['sites'])
        print('CFA lengths', len(frame['cfa']), len(obj.frame(sec, 0)['cfa']), len(linked.frame(addr)['cfa']))
        require(status == (['padding']*2 if va == OPTIONAL else ['equal']*2), status)
        if va == OPTIONAL:
            for f in (obj.frame(sec, 0), linked.frame(addr)):
                require(f['cfa'] == frame['cfa'] + bytes(4), 'CFA padding')
        fields, placed = [], bytearray(raw)
        for (off, (kind, idx, add)), dest in zip(sorted(obj.relocations(sec).items()), edges, strict=True):
            ref = symbol(obj, idx)
            require(kind == (9 if dest in SLOTS or dest == CLOSE else 4) and add == -4, ref)
            require(NAMES[dest] in ref and names.setdefault(dest, ref) == ref, ref)
            require(raw[off:off+4] == bytes(4) and im.operand(va, off) == dest, off)
            if kind == 4 and dest != RESUME:
                local = base['destination'](actual, addr, off)
                require(calls.setdefault(dest, local) == local, ref)
                match, = [s for s in symtab.get_symbol_by_name(ref) if s['st_value'] == local]
                require(match['st_info']['type'] == 'STT_FUNC', ref)
                if dest == ERROR:
                    # Two local error destructors have the same spelling. Use the
                    # section targeted in this CGU and the actual direct call.
                    _, _, section, pos, _ = obj.syms[idx]
                    code = obj.section(section)
                    require(pos == 0 and len(code) == match['st_size'], ref)
                    rels = [dict(offset=o, width=4, kind=k, addend=a)
                            for o, (k, _, a) in obj.relocations(section).items()]
                    require(compare(code, linked.body(local, len(code)), rels)['relocation_qualified'], ref)
                    print('error destructor sizes', sorted(s['st_size'] for s in symtab.get_symbol_by_name(ref)),
                          'selected', len(code))
            fields.append(dict(offset=off, width=4, kind=kind, addend=add))
            struct.pack_into('<i', placed, off, dest-va-off-4)
            print('edge', hex(off), kind, add, ref, hex(dest))
        result = compare(raw, original, fields)
        require(result['relocation_qualified'] and placed == original and
                compare(actual, original, fields)['relocation_qualified'], name)
        if DROP in edges:
            field = fields[edges.index(DROP)]['offset']
            wrong = bytearray(placed)
            struct.pack_into('<i', wrong, field, 0x4779700-va-field-4)
            require(len(im.body(0x4779700)) == 442 and wrong != original and
                    compare(raw, wrong, fields)['relocation_qualified'], 'wrong drop')
            print('drop field', hex(field), 'wrong sibling 0x4779700 rejected by placement')
        print('comparison', result)
        controls(raw, original, fields, va, placed)
        records.append(dict(build=kind_name, start=va, end=va+size, symbol=name, source_offset=len(bodies),
                            source_body_sha256=digest(raw), target_body_sha256=digest(original),
                            comparison=result, relocations=fields, destinations=edges,
                            unwind=status, sites=frame['sites']))
        bodies += raw
    for dest in (OPEN, FLUSH, ERROR, DROP, RELEASE):
        local = calls[dest] if dest in calls else linked.symbols[names[dest]]
        target = SLOTS.get(dest, dest)
        print('helper sizes local/target', hex(target), linked.frame(local)['range'],
              len(im.body(target)), digest(im.body(target)))
    if kind_name == 'optional':
        return bodies, records
    variant = functions(path/'control')
    for va in rules:
        key, = [s for s in variant if 'drop_in_place' in s and NAMES[va] in s]
        obj, sec, n = variant[key]
        raw = obj.section(sec)
        if va == STREAM:
            require(n == 132, 'inline control')
        else:
            o, s, _ = funcs[names[va]]
            require(raw == o.section(s), key)
        print('threshold 225', hex(va), n, digest(raw))
    return bodies, records


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    windows = []
    for i, row in enumerate(records):
        va = row['start']
        if va not in LABELS:
            continue
        require(row['end'] == va+OTHER[va][0] and row['comparison']['relocation_qualified'], va)
        windows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), component='foundation', target='node115',
            label=f"Foundation {LABELS[va]} ({va:#x})", start=va, end=row['end'],
            target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0 ThinLTO',
            source=dict(path=body, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
            relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    require([w['start'] for w in windows] == list(LABELS), 'owners')
    return dict(windows=windows, evidence_sha256={body: bodies_sha, report: census_sha})
if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    body, report = check(args.directory)
    for name, data in [('bodies.bin', body), ('census.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode())]:
        print(name, digest(data))
        if args.record:
            (HERE/name).write_bytes(data)
        else:
            require((HERE/name).read_bytes() == data, name)
