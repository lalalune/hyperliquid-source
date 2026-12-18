"""RE-012 #3927. Follow the startup iterator and two cold exits in one compilation."""
import argparse
import importlib.util
import json
import struct
import sys
from hashlib import sha256
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path('research/work-items')
HEIGHT = ROOT / 'RE-012-node115-startup-end-height-rebuild/exits'
SAMPLE = ROOT / 'RE-012-node115-startup-sample-5accff0'
sys.path.insert(0, str(HEIGHT))
import verify as exits
spec = importlib.util.spec_from_file_location("sample", SAMPLE / "census.py")
sample = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sample)
from frames import unwind
from walk import require
from objects import Objects, symbol

SCAN, DIRECTORY = 0x595b1a0, 0x595b520
COLLECT, FOLD = sample.CASES
MSG, PARSE = 0x4ece230, 0x4ece7b0
STRING_CTOR, INT_CTOR = 0x4ece2a0, 0x4ece3f0
STRING_TABLE, INT_TABLE = 0x649e478, 0x649e508
INT_ID, STR_ID, BOX_ID = 0x454260, 0x454c30, 0x453f70
DROP, FREE, RESUME = 0x582ae20, 0x64df4a0, 0x63f0a50
TABLES = {
    STRING_TABLE: [0x4ecddc0, 0x4ecdc50, 0x4ecdf40, 0x4ece020, 0x4ece1a0, 0x4ecdee0],
    INT_TABLE: [0x4ecde90, 0x4ecdc70, 0x4ecdf50, 0x4ecdf90, 0x4ece0b0, 0x4ecdee0],
}
ROLES = ['11object_drop', '10object_ref', '12object_boxed', '15object_downcast',
         '17object_drop_front', '12no_backtrace']
GOT = {**sample.GOT, 0x64df490: 0x141e251, 0x64e00b8: 0x5c8afb0}
EXTERNAL = {
    0x64e00b8: 'Backtrace7capture', FREE: '_rjem_sdallocx', RESUME: '_Unwind_Resume',
    0x64df480: '_rjem_malloc', 0x64df490: 'handle_alloc_error', 0x64df4c0: 'panic_in_cleanup',
    DROP: 'LazyLock', 0x4e4e1f0: 'drop_in_place',
}
DEST = {
    MSG: [0x64e00b8, STRING_CTOR, FREE, RESUME], PARSE: [0x64e00b8, INT_CTOR],
    STRING_CTOR: [STRING_TABLE, 0x64df480, 0x64df490, 0x4e4e1f0, RESUME, 0x64df4c0],
    INT_CTOR: [INT_TABLE, 0x64df480, 0x64df490, DROP, RESUME, 0x64df4c0],
    0x4ecddc0: [DROP, FREE, FREE, FREE, FREE, RESUME],
    0x4ecdc50: [0x649ddd8], 0x4ecdf40: [0x649e378], 0x4ece020: [STR_ID],
    0x4ecdc70: [0x649dec8], 0x4ecdf50: [0x649e3f0], 0x4ecdf90: [INT_ID],
    0x4ecdee0: [], 0x4e62510: [INT_ID], 0x4e624e0: [BOX_ID],
    **{va: [DROP, FREE, FREE, RESUME] for va in (0x4ecde90, 0x4ece0b0, 0x4ece1a0)},
}


def digest(data):
    return sha256(data).hexdigest()


def place(code, va, fields, native):
    result = bytearray(code)
    for off, dest in fields:
        require(result[off:off+4] == bytes(4), 'placeholder')
        struct.pack_into('<i', result, off, dest - va - off - 4)
    require(result == native, f'placement {va:#x}')


def check_table(m, va, raw, slots):
    require(m.read(va, len(raw)) == raw, 'table contents')
    require({i: m.relative[va+i] for i in range(0, len(raw), 8) if va+i in m.relative}
            == slots, 'table pointers')


def tables(o, m, va, elf, sym, names, result):
    index = sym['st_shndx']
    raw = elf.get_section(index).data()
    require(sym['st_value'] == 0 and len(raw) == (48 if va in TABLES else 88), 'table size')
    links = o.links(elf, index)
    names_here = {}
    for off, (kind, add, s) in sorted(links.items()):
        require((kind, add) == (1, 0) and raw[off:off+8] == bytes(8), 'R_X86_64_64')
        names_here[off] = symbol(elf, s)
    if va in TABLES:
        slots = {8*i: dst for i, dst in enumerate(TABLES[va])}
        for off, dst in slots.items():
            name = names_here[off]
            require(ROLES[off//8] in name and
                    (off == 40 or ('ParseIntError' if va == INT_TABLE else '6String') in name),
                    'dispatch role')
            require(names.setdefault(dst, name) == name, 'shared method')
    else:
        # Error trait table. Preserve all slot references, follow type_id for the parser.
        slots = {off: m.relative[va+off] for off in names_here}
        size, align = struct.unpack_from('<QQ', raw, 8)
        require((size, align) == {0x649ddd8: (24, 8), 0x649e378: (80, 8),
                                  0x649dec8: (1, 1), 0x649e3f0: (64, 8)}[va], 'layout')
        require(slots[40] == va - 32 and '7type_id' in names_here[56], 'trait structure')
        if va in (0x649dec8, 0x649e3f0):
            require(slots[56] == (0x4e62510 if va == 0x649dec8 else 0x4e624e0)
                    and 'ParseIntError' in names_here[56], 'type id edge')
            names[slots[56]] = names_here[56]
    check_table(m, va, raw, slots)
    for off in slots:
        exits.reject(lambda: check_table(m, va, raw, {**slots, off: slots[off]+16}))
    result[hex(va)] = dict(raw=raw.hex(), symbols=names_here, slots=slots)


def metadata(o, elf, index, code, m, eh, frames, va, parent=None):
    fr = frames[va]
    obj, lsda = o.frame(elf, index, len(code))
    target = unwind(eh, fr['fde'] - eh['sh_addr'], fr['end'] - va, va)
    if parent:
        require(json.loads(json.dumps(obj['rules'])) == parent['object_cfi']['rules'], 'prior CFI')
        require(lsda.hex() == parent['object_lsda'] and fr == parent['frame']
                and m.read(va, fr['end'] - va).hex() == parent['native'], 'prior parent')
        pairs = parent['pairs']
    else:
        require(bool(lsda) == bool(fr['lsda']), 'LSDA presence')
        if lsda:
            require(m.read(fr['lsda'], len(lsda)) == lsda, f'LSDA {va:#x}')
        pairs = [(i, i) for i in range(len(code))]
    exits.compare_rules(target, obj, pairs)
    return dict(frame=fr, target=target, source=obj, lsda=lsda.hex())


def parents(o, m, eh, frames, prior, names):
    rows = {}
    for key, va, part in [('scan', SCAN, 'startup23replica_cmds_end_height'),
                          ('directory', DIRECTORY, 'startup10end_height')]:
        name = o.find(part)
        names[va] = name
        e, idx, code = o.text(name)
        row = prior[key]
        require(row['start'] == va and row['body'] == code.hex(), 'prior body')
        refs = []
        for (off, (kind, add, s)), r, field in zip(sorted(o.links(e, idx).items()),
                row['relocations'], row['fields'], strict=True):
            require((off, kind, add) == (r['offset'], r['kind'], r['addend']), 'prior RELA')
            dst = field['destination']
            if dst in (COLLECT, MSG, PARSE):
                target = symbol(e, s)
                x = field['target_offset']
                require(kind == 4 and code[off-1:off+4] == b'\xe8'+bytes(4)
                        and m.read(va+x-1, 5) == b'\xe8'+struct.pack('<i', dst-va-x-4)
                        and names.setdefault(dst, target) == target, 'parent edge')
                refs.append((off, x, dst, target))
        require([r[2] for r in refs] == ([COLLECT] if va == SCAN else [MSG, MSG, PARSE]), 'edges')
        rows[key] = dict(symbol=name, sha256=digest(code), edges=refs,
                         unwind=metadata(o, e, idx, code, m, eh, frames, va, row))
    return rows


def evaluate(folder, m, eh, frames, prior):
    o = Objects(folder)
    names, data, records = {}, {}, {}
    parent = parents(o, m, eh, frames, prior, names)
    samples = sample.extract(folder)
    names[FOLD] = samples[1]['symbol']
    expected = dict(DEST)
    for va, row in zip(sample.CASES, samples, strict=True):
        require(names[va] == row['symbol'], 'collection symbol')
        _, expected[va] = sample.place(va, row)
    order = [COLLECT, FOLD, MSG, PARSE, STRING_CTOR, INT_CTOR,
             *dict.fromkeys(TABLES[STRING_TABLE] + TABLES[INT_TABLE]), 0x4e62510, 0x4e624e0]
    for va in order:
        name = names[va]
        e, idx, code = o.text(name)
        require(m.fdes[va] == va + len(code), f'extent {va:#x}')
        native = m.read(va, len(code))
        refs, fields = [], []
        for (off, (kind, add, s)), dest in zip(sorted(o.links(e, idx).items()), expected[va], strict=True):
            target = symbol(e, s)
            ref = dict(offset=off, kind=kind, addend=add, symbol=target, destination=dest)
            require(add == -4, 'PC relative addend')
            if dest in GOT:
                require(kind == 9 and m.relative[dest] == GOT[dest], 'slot')
                ref['relative'] = GOT[dest]
            elif dest in m.fdes or dest == RESUME:
                require(kind == 4 and code[off-1] == 0xe8, 'direct call')
            else:
                require(kind == 2, 'PC32')
                if dest in (INT_ID, STR_ID, BOX_ID):
                    raw = e.get_section(s['st_shndx']).data()[s['st_value']:][:16]
                    linked = m.read(dest, 16)
                    require(len(raw) == 16 and (raw == linked) == (dest != BOX_ID), 'type constant')
                    ref.update(source_data=raw.hex(), target_data=linked.hex())
                else:
                    tables(o, m, dest, e, s, names, data)
            if dest in EXTERNAL:
                require(EXTERNAL[dest] in target, 'external role')
            if dest in (STRING_CTOR, INT_CTOR):
                require('9construct' in target and
                        ('6String' if dest == STRING_CTOR else 'ParseIntError') in target, 'constructor')
                names[dest] = target
            if dest in names:
                require(names[dest] == target, 'same symbol')
            fields.append((off, dest))
            refs.append(ref)
        place(code, va, fields, native)
        if va in (0x4ecdf90, 0x4ece020):
            # The two downcasts have identical bytes outside the single PC32 field.
            wrong_id = STR_ID if va == 0x4ecdf90 else INT_ID
            exits.reject(lambda: place(code, va, [(8, wrong_id)], native))
        for i in range(len(code)):
            bad = bytearray(code)
            bad[i] ^= 1
            exits.reject(lambda: place(bad, va, fields, native))
        for i, (off, dest) in enumerate(fields):
            wrong = fields.copy()
            wrong[i] = (off, dest+16)
            exits.reject(lambda: place(code, va, wrong, native))
        for wrong in (code[:-1], code+b'\0'):
            exits.reject(lambda: place(wrong, va, fields, native))
        records[hex(va)] = dict(symbol=name, source=code.hex(), target=native.hex(),
                                raw_equal_bytes=sum(x == y for x, y in zip(code, native)),
                                outside=len(code)-4*len(fields), placed=len(code), fields=refs,
                                unwind=metadata(o, e, idx, code, m, eh, frames, va))
    require('3msg' in names[MSG] and '6String' in names[MSG]
            and '4From' in names[PARSE] and 'ParseIntError' in names[PARSE], 'parent roles')
    require(len(records) == 19 and len(data) == 6, 'graph coverage')
    require(records['0x4ecdf90']['fields'][0]['source_data'] ==
            records['0x4e62510']['fields'][0]['source_data'], 'shared parser TypeId')
    return dict(parents=parent, functions=records, tables=data)


def control(path, expected):
    o = Objects(path)
    result = []
    for parts in [('startup23replica_cmds_end_height',), ('spec_from_iter_nested',),
                  ('adapters3map', '4fold'), ('startup10end_height',)]:
        name = o.find(*parts)
        _, _, body = o.text(name)
        result.append(dict(symbol=name, length=len(body), sha256=digest(body)))
    require([r['length'] for r in result] == expected, 'profile control')
    return result


def main():
    p = argparse.ArgumentParser()
    p.add_argument('a', type=Path)
    p.add_argument('b', type=Path)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    require(args.a.resolve() != args.b.resolve(), 'separate builds')
    m = exits.arg.count.rep.readers.Image()
    sha = digest(m.data)
    require(sha == exits.v.LINK.BASE.TARGET_SHA, 'target')
    print('RE-012 #3927 #115', sha)
    eh = ELFFile(BytesIO(m.data)).get_section_by_name('.eh_frame')
    _, records = exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    frames = {r['start']: r for r in records}
    for va in [SCAN, DIRECTORY, COLLECT, FOLD, *DEST]:
        overlap = [r for r in records if r['start'] < m.fdes[va] and va < r['end']]
        require(overlap == [frames[va]] and frames[va]['end'] == m.fdes[va], 'overlapping FDE')
    prior = (HEIGHT / 'comparison.json').read_bytes()
    parents = json.loads(prior)
    require(digest(prior) == 'a8dff54a251a328c8d1a162160abe8f66299787ec679cfefd534d29a68f6d5ea',
            'reviewed parent export')
    require(parents['target_sha256'] == sha and m.read(RESUME, 6).hex() == 'ff2522d70f00', 'input')
    first, repeat = [evaluate(path/'joint', m, eh, frames, parents['records'])
                     for path in (args.a, args.b)]
    require(first == repeat, 'build drift')
    require([first['functions'][hex(va)]['placed'] for va in (COLLECT, FOLD)] == [368, 404]
            and [len(bytes.fromhex(parents['records'][key]['body']))
                 for key in ('scan', 'directory')] == [866, 1809], 'joint sizes')
    first.update(target_sha256=sha, prior_sha256=digest(prior),
                 default=control(args.a/'default', [866, 368, 255, 1809]),
                 hot=control(args.a/'hot', [866, 368, 404, 2269]))
    print('scan collector fold directory')
    print('default 866 368 255 1809, hot 866 368 404 2269, joint 866 368 404 1809')
    print('VA raw outside_RELA placed RELA LSDA')
    rows = first['functions']
    for va, r in rows.items():
        print(va, r['raw_equal_bytes'], r['outside'], r['placed'], len(r['fields']),
              len(r['unwind']['lsda'])//2)
    print(len(rows), 'distinct functions', sum(r['outside'] for r in rows.values()), 'outside RELA',
          sum(r['placed'] for r in rows.values()), 'placed')
    require(rows['0x4ecdf90']['source'] == rows['0x4ece020']['source'], 'downcast twins')
    print('rejected both swapped TypeId bindings')
    print('rejected one mutation per code byte,', sum(len(r['fields']) for r in rows.values()),
          'wrong destinations,', 2*len(rows), 'lengths and',
          sum(len(r['slots']) for r in first['tables'].values()), 'redirected slots')
    for va in (0x4ece020, 0x4ecdf90, 0x4e62510, 0x4e624e0):
        field, = rows[hex(va)]['fields']
        print(hex(va), hex(field['destination']), 'object', field['source_data'], 'target', field['target_data'])
    raw = (json.dumps(first, separators=(',', ':'))+'\n').encode()
    path = Path(__file__).with_name('graph.json')
    if args.write:
        path.write_bytes(raw)
    require(raw == path.read_bytes(), 'export drift')
    print('two equal joint exports', digest(raw))


if __name__ == '__main__':
    main()
