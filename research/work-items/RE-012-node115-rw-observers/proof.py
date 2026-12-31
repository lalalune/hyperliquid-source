"""RE-012. Bind the complete #115 RW observer factory, table, map search and exits."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-012-node115-registry-keys'))
from replay import (SHA256, Object, Units, compare, displacement, image, require,
                    row, select, stable, summarize)
from abci_greeting_115 import eh_frame_records, parse_lsda, sections

POOL = runpy.run_path(HERE.parent/'RE-012-node115-pool-constructor/proof.py')
SITES = POOL['SITES']
FACTORY, ACTION, SEARCH = 0x47721f0, 0x4772530, 0x476b250
SHIM, DROP, FIRST, SECOND = 0x476fe80, 0x476ff50, 0x47702a0, 0x47708f0
TREE, OBSERVER = 0x4766c60, 0x4770650
TABLE, ACCESS, SLICE, STRING = 0x64965c8, 0x4770c30, 0x47735c0, 0x476f480
RELEASE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
DESTS = {
    FACTORY: [SLICE, 0x64eb1a0, 0x434d59, 0x64df6e8, 0x459818, 0x64e1020, 0x64df508,
              RELEASE, 0x64df498, 0x64df480, 0x64df508, 0x64df508, 0x64df480, 0x64df508,
              SITES+16, SITES, TABLE, 0x64df490, RELEASE, DROP, OBSERVER, PANIC, OBSERVER,
              SECOND, FIRST, RESUME, PANIC],
    SHIM: [ACTION, DROP, DROP, RESUME, PANIC],
    DROP: [RELEASE, TREE, RELEASE, TREE, RELEASE, SECOND, RELEASE, RESUME, PANIC],
    SECOND: [RELEASE, TREE],
    FIRST: [RELEASE, TREE],
    SEARCH: [0x64dfb50]*5,
    ACTION: [0x64eb1a0, STRING, 0x434d7d, 0x64df6e8, 0x458d18, 0x64dfb50, SEARCH,
             0x459490, 0x459538, 0x64dfb50, SEARCH, STRING, 0x432e2d, 0x64df6e8,
             0x64e1020] + [RELEASE]*6 + [RESUME],
}
# Independent offsets in the longer/shorter layouts. Never compare a prefix
# of the action function or treat absence of a comparison as a match.
ACTION_OFFSETS = [
    0x4772556, 0x4772567, 0x4772573, 0x4772586, 0x47725bb, 0x4772657, 0x47726de,
    0x4772733, 0x4772751, 0x47727f7, 0x477286a, 0x47728bc, 0x47728d7, 0x47728ea,
    0x4772916, 0x4772943, 0x477295a, 0x477296e, 0x477299c, 0x47729c3, 0x47729d7, 0x47729df,
]
GOT = {**POOL['GOT'], 0x64eb1a0: ('rw_lock..Access$u20$as', ACCESS)}
LOCAL = {**POOL['LOCAL'], DROP: (4, 'profiles..factory..'), ACTION: (4, '7factory28_'),
         TREE: (4, 'btree..map..BTreeMap'), FIRST: (4, 'option..Option$LT$node115_base..l1_map'),
         SECOND: (4, 'option..Option$LT$node115_base..l1_map'), SEARCH: (4, '16binary_search_by')}
LITERALS = {
    0x434d59: b'\x11profiled_rw_lock/\xc0\x09/acquire_\xc0\x04_all\0',
    0x434d7d: b'\x08compute_\xc0\x01/\xc0\0', 0x432e2d: b'\x11profiled_rw_lock/\xc0\x01/\xc0\0',
    0x459818: struct.pack('<d', .025), 0x458d18: struct.pack('<d', .02),
    0x459490: struct.pack('<d', .5), 0x459538: struct.pack('<d', .25),
}


class Probe(Units):
    def __init__(self, directory):
        self.all, self.group, self.binary = {}, [], 'locksbin'
        for path in sorted(directory.glob('locksbin.*.o')):
            obj = Object(path)
            if path.name.startswith('locksbin.locks.'):
                self.group.append(obj)
            for n, sec, pos, size, kind in obj.symbols:
                if sec and n:
                    self.all.setdefault(n, []).append((obj, sec, pos, size, kind))


def check_data(im, u, owner, symbol, dest, found):
    if dest in (SITES, SITES+16):
        return POOL['data_reference'](im, u, owner, symbol, dest, found)
    obj, sec, pos = u.data(owner, symbol)
    data = obj.data[sec][pos:]
    if dest in LITERALS:
        expected = LITERALS[dest]
        require(data[:len(expected)] == im.read(dest, len(expected)) == expected, 'literal')
        return dict(literal=expected.hex())
    require(dest == TABLE and not pos and
            data == im.read(dest, 48) == struct.pack('<6Q', 0, 96, 8, 0, 0, 0), 'capture')
    slots = []
    want = [(0, DROP, 'profiles..factory..'), (24, SHIM, 'vtable.shim'),
            (32, ACTION, '7factory28_'), (40, ACTION, '7factory28_')]
    for (off, kind, add, sym), (index, pc, fragment) in zip(obj.rela(sec), want, strict=True):
        child = u.func(obj, sym)
        require((off, kind, add) == (index, 1, 0) and im.relative()[dest+off] == pc
                and fragment in child[1] and found.setdefault(pc, child) == child, 'table binding')
        slots.append(dict(offset=off, target=im.exact_fde(pc), symbol=stable(child[1])))
    return dict(raw=data.hex(), slots=slots)


def bind(im, u, found, pc, fn, info):
    target = bytes.fromhex(info['target'])
    items = []
    for index, (rel, dest) in enumerate(zip(fn[0].rela(fn[2]), DESTS[pc], strict=True)):
        off, kind, add, symbol = rel
        at = ACTION_OFFSETS[index]-pc if pc == ACTION else off
        require(displacement(pc, target, at) == dest, f'operand at {pc+at:#x}')
        require(add == (12 if dest == SITES+16 else -4), 'addend')
        name = stable(symbol[0])
        item = dict(offset=off, target_offset=at, operand=dest, symbol=name)
        if dest in (0x64df508, 0x64dfb50):
            expected = 'memcpy' if dest == 0x64df508 else 'memcmp'
            require(kind == 9 and name == im.imports[dest] == expected, 'external import')
        elif dest == RESUME:
            stub = im.read(RESUME, 6)
            slot = displacement(RESUME, stub, 2)
            require(kind == 4 and stub[:2] == b'\xff\x25' and
                    name == im.imports[slot] == '_Unwind_Resume', 'resume')
            item.update(slot=slot)
        elif dest in GOT or dest in LOCAL:
            if dest in GOT:
                fragment, entry = GOT[dest]
                require(kind == 9 and im.relative()[dest] == entry, 'GOT binding')
            else:
                code, fragment = LOCAL[dest]
                entry = dest
                require(kind == code, 'local binding')
            require(fragment in name, 'callee '+name)
            item.update(target=im.exact_fde(entry))
            if not fragment.startswith('_rjem_'):
                child = u.child(fn, off, fragment)
                require(found.setdefault(entry, child) == child, 'repeated callee')
        else:
            require(kind == 2, 'constant kind')
            item.update(check_data(im, u, fn[0], symbol, dest, found))
        items.append(item)
    return items


def controls(fn, info):
    target = bytes.fromhex(info['target'])
    fields = info['relocations']
    pc = info['start']
    mask = set()
    for field, expected in zip(fields, DESTS[pc], strict=True):
        off = field['offset']
        mask.update(range(off, off+4))
        bad = bytearray(target)
        bad[off] ^= 1
        require(compare(fn[3], bytes(bad), fields)['relocation_qualified'] and
                displacement(pc, bad, off) != expected, 'masked redirect')
    for off in set(range(len(target))) - mask:
        bad = bytearray(target)
        bad[off] ^= 1
        require(compare(fn[3], bytes(bad), fields)['non_relocation_difference_offsets'] == [off],
                'unmasked mutation')
    return dict(redirects=len(fields), unmasked=len(target)-len(mask))


def unwind(im, found):
    secs = sections(im.blob)
    lengths = {FACTORY: 64, SHIM: 28, DROP: 32, SEARCH: 0, FIRST: 0, SECOND: 0}
    rows = []
    for fde in eh_frame_records(im.blob, secs)[1]:
        pc = fde['start']
        if pc not in lengths:
            continue
        obj, name, _, body = found[pc]
        section = '.gcc_except_table.'+name
        require(fde['end'] == pc+len(body), 'FDE extent')
        n = lengths.pop(pc)
        if not n:
            require(not fde.get('lsda') and section not in obj.data, 'unexpected exception table')
            rows.append(dict(start=pc, address=None))
            continue
        raw = obj.data[section]
        require(not list(obj.rela(section)) and len(raw) == n and
                raw == im.read(fde['lsda'], n), 'exception table')
        entries = [dict(e, raw=e['raw'].hex()) for e in parse_lsda(im.blob, secs, fde)]
        rows.append(dict(start=pc, address=fde['lsda'], raw=raw.hex(), entries=entries))
    require(not lengths, 'missing unwind coverage')
    return rows


def edges(im):
    rel = im.relative()
    require(rel[0x64e5bf8] == 0x64fdc1c and im.read(0x64fdc1c, 1) == b'\x01', 'initial enable')
    require(rel[0x64e5c00] == FACTORY and rel[0x64e1028] == 0x1562120, 'call slots')
    # Both name branches, mode and destination selected by each factory call,
    # both 680-byte copies, the shared flag and the two post-unlock draws.
    spans = {
        0x5649864: '488b058dc3e900440fb638',
        0x5649895: '488b055cc3e900440fb638',
        0x56498ab: '44887c2407',
        0x5649ae3: '488dbc24700800004c8d8424900000004c8d8c24500100004c89ee4889dab901000000ff15f4c0e900',
        0x5649b40: '488dbc24500100004c8d8424300100004c8d8c24900000004c89ee4889da31c9ff159ac0e900',
        0x5649bb4: '498dbe58010000488db42470080000baa802000041ffd7'
                   '498dbe00040000488db42450010000baa802000041ffd7807c240700',
        0x5649c61: '410f9586400b0000',
        0x4fc0199: '410fb687400b00008844240f',
        0x4fc068a: '807c240f0074154180bfa006000001750bbf32000000ff1582095201',
        0x4fcac4d: '410fb687400b00008844240f',
        0x4fcaf35: '807c240f0074154180bff803000001750bbf32000000ff15d7605101',
    }
    observations = []
    for pc, expected in spans.items():
        length = len(expected)//2
        raw = im.read(pc, length)
        require(raw.hex() == expected and im.fde(pc) == im.fde(pc+length-1), 'caller span')
        observations.append(dict(start=pc, fde=im.fde(pc), raw=expected))
    for pc, slot in ((0x5649864, 0x64e5bf8), (0x5649895, 0x64e5bf8),
                     (0x5649b06, 0x64e5c00), (0x5649b60, 0x64e5c00),
                     (0x4fc06a0, 0x64e1028), (0x4fcaf4b, 0x64e1028)):
        offset = 3 if slot == 0x64e5bf8 else 2
        require(displacement(pc, im.read(pc, offset+4), offset) == slot, 'slot')
    require(displacement(0x5649b75, im.read(0x5649b75, 7), 3) == 0x64df508
            and im.imports[0x64df508] == 'memcpy', 'profile copies')
    return observations


def run(exact, layout, read, previous):
    im = image()
    u = Probe(exact)
    found = {FACTORY: select(u.group, '7factory17h', FACTORY)}
    result = dict(target_sha256=SHA256, records=[], supporting=[], callers=edges(im), variants=[])
    bodies = []

    def add(group, owner, pc, fn):
        info = row(im, owner, pc, fn, sum(map(len, bodies)))
        bodies.append(fn[3])
        result[group].append(info)
        return info

    # The primary and secondary cleanup FDEs share one rebuilt monomorph.
    # Retain both results but use just the secondary in the census.
    for pc in (FACTORY, ACTION, SEARCH, SHIM, DROP, SECOND, FIRST):
        fn = found[pc]
        info = add('records' if pc != FIRST else 'supporting', u, pc, fn)
        info['bindings'] = bind(im, u, found, pc, fn, info)
        if pc == ACTION:
            require(info['comparison'] is None and info['source_size'] == 1212, 'review action')
        else:
            require(info['comparison']['relocation_qualified'], f'body mismatch {pc:#x}')
            info['controls'] = controls(fn, info)
    require(found[FIRST] == found[SECOND], 'map drop sharing')
    result['unwind'] = unwind(im, found)
    helpers = set(found) - set(DESTS)
    require(helpers == {SLICE, STRING, ACCESS, TREE, OBSERVER, 0x1548bb0, 0x141e3a0,
                        0x141e251, 0x141e264, 0x1680cab}, 'helper set')
    for pc in sorted(helpers):
        child = add('supporting', u, pc, found[pc])
        if pc == 0x1548bb0:
            require(child['comparison'] is None and child['source_size'] == 446, 'shared observer')
        else:
            require(child['comparison']['relocation_qualified'], 'supporting function')
    for i, control in enumerate((layout, read)):
        other = Probe(control)
        alt = add('variants', other, FACTORY, select(other.group, '7factory17h', FACTORY))
        if i == 0:
            diffs = alt['comparison']['non_relocation_difference_offsets']
            require((len(diffs), diffs[0], diffs[-1]) == (73, 572, 658), 'layout control')
        else:
            require(alt['comparison'] is None and alt['source_size'] == 834, 'read control')
    prior = Units(previous, 'lock-profiles')
    prior.group = list({o for symbols in prior.all.values() for o, *_ in symbols})
    minute = select(prior.group, 'MinuteCounter9increment', 0x4770c90)
    alt = add('variants', prior, 0x4770c90, minute)
    require(alt['comparison'] is None and alt['source_size'] == 671, '12-unit counter')
    prior.child(minute, 523, '5Reset5apply')
    result['summary'] = summarize([r['comparison'] for r in result['records'] if r['comparison']])
    return result, ''.join(code.hex()+'\n' for code in bodies)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('exact', 'layout', 'read', 'previous'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result, raw = run(args.exact, args.layout, args.read, args.previous)
    for file, content in [('rebuilt.hex', raw), ('records.json', json.dumps(result, indent=2, sort_keys=True)+'\n')]:
        if args.write:
            (HERE/file).write_text(content)
        else:
            require((HERE/file).read_text() == content, file+' differs')
    print(SHA256, result['summary'])
    for group in ('records', 'supporting', 'variants'):
        for r in result[group]:
            c = r['comparison']
            print(group, hex(r['start']), r['end']-r['start'], r['source_size'],
                  (c['raw_equal_bytes'], c['non_relocation_bytes'],
                   len(c['non_relocation_difference_offsets'])) if c else 'extent mismatch',
                  r.get('controls', ''))
