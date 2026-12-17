"""Verify the sampled #115 TCP block update and growth of the observer table."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent/'RE-012-node115-lz4-timing'
sys.path.insert(0, str(HERE.parent/'RE-012-node115-registry-keys'))
from replay import (SHA256, Object, Units, compare, displacement, image, require, row,
                    select, sha, stable, summarize)
from abci_greeting_115 import eh_frame_records, parse_lsda, sections

RECORD, GROW, HASH = 0x47855c0, 0x47649a0, 0x4767440
DRAW, NEW, UPDATE = 0x1562120, 0x1548bb0, 0x1547530
SLOT = 0x64fdc70
DROP = 0x47634d0
DESTS = {
    RECORD: [
        0x64e1028, SLOT+56, SLOT, SLOT+40, HASH, SLOT+16, SLOT+8, SLOT+24,
        0x7e1c9e, 0x7e1c9c, 0x47735c0, 0x64e1370, 0x44f828, 0x64df6e8, 0x452ea0,
        0x64e1020, 0x64df4a0, 0x64df508, SLOT+8, SLOT+16, 0x64df508, SLOT+24,
        0x450790, SLOT+24, 0x64976d0, 0x64e1010, SLOT, SLOT, SLOT+56, 0x6497568,
        0x6497500, 0x64df9f0, SLOT, SLOT, 0x64e01f8, SLOT, 0x64e0f38, SLOT+8,
        SLOT+40, 0x64eb140, 0x64df4a0, SLOT, 0x63f0a50, SLOT, 0x64e0f38, 0x64df4c0,
    ],
    GROW: [
        0x64df480, 0x64df750, HASH, 0x64df508, 0x454f80, 0x454f80, 0x64df568,
        DROP, HASH, 0x64df508, 0x64df4a0, 0x49bd80, 0x641cc98, 0x64df6b8,
        0x64df490, 0x4763750, 0x63f0a50, 0x4763690, 0x63f0a50, 0x64df4c0,
    ],
}
GOT = {
    0x64e1028: ('13sample_one_in', DRAW), 0x64e1370: ('7Display3fmt', 0x16882a0),
    0x64df6e8: ('12format_inner', 0x141e3a0), 0x64e1020: ('8Observer3new', NEW),
    0x64e1010: ('8Observer6record', UPDATE), 0x64df9f0: ('Once4call', 0x5c87d50),
    0x64e01f8: ('RawMutex9lock_slow', 0x5bb59d0), 0x64e0f38: ('RawMutex11unlock_slow', 0x5bb5650),
    0x64eb140: ('14reserve_rehash', GROW), 0x64df4c0: ('panic_in_cleanup', 0x1680cab),
    0x64df480: ('_rjem_malloc', 0x6355830), 0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64df6b8: ('panic_fmt', 0x1680e80), 0x64df490: ('handle_alloc_error', 0x141e251),
}
DIRECT = {
    HASH: (4, 'BuildHasher8hash_one'), 0x47735c0: (2, 'Display$GT$3fmt'),
    DROP: (2, 'FnOnce9call_once'), 0x4763750: (4, 'prepare_resize'),
    0x4763690: (4, 'rehash_in_place'),
}
IMPORTS = {0x64df508: 'memcpy', 0x64df750: 'memset', 0x64df568: 'memmove', 0x63f0a50: '_Unwind_Resume'}
LITERALS = {0x7e1c9e: 3, 0x7e1c9c: 2, 0x44f828: 14, 0x452ea0: 16, 0x450790: 16,
            0x454f80: 16, 0x49bd80: 28}
LOCATIONS = {0x64976d0: ('net_utils/src/tcp/lz4_stats.rs', 68, 18),
             0x6497500: ('library/std/src/sync/once.rs', 219, 20),
             0x641cc98: ('/rust/deps/hashbrown-0.16.1/src/raw/mod.rs', 37, 40)}


class Probe(Units):
    def __init__(self, directory):
        self.all, self.group, self.binary = {}, [], 'lz4bin'
        for path in sorted(directory.glob('lz4bin.*.o')):
            obj = Object(path)
            if path.name.startswith('lz4bin.lz4.'):
                self.group.append(obj)
            for n, sec, pos, size, kind in obj.symbols:
                if sec and n:
                    self.all.setdefault(n, []).append((obj, sec, pos, size, kind))


def address(pc, target, off):
    # cmp [rip+disp],0 and shufpd [rip+disp],2 have an extra immediate.
    return displacement(pc, target, off) + int(pc == RECORD and off in (310, 730))


def data_ref(im, rel, u, ob, sym, dest, helpers):
    obj, sec, pos = u.data(ob, sym)
    raw = obj.data[sec][pos:]
    if dest in LITERALS:
        n = LITERALS[dest]
        require(len(raw) >= n and raw[:n] == im.read(dest, n), 'literal')
        return dict(literal=raw[:n].hex())
    refs = list(obj.rela(sec))
    if dest in LOCATIONS:
        (o, kind, add, file), = refs
        require((o, kind) == (0, 1) and raw == im.read(dest, 24), 'Location')
        block, name, start = u.data(obj, file)
        n = struct.unpack_from('<Q', raw, 8)[0]
        path = block.data[name][start+add:start+add+n]
        require(path == im.read(rel[dest], n) and im.location(dest, rel) == LOCATIONS[dest], 'file')
        return dict(path=path.decode(), raw=raw.hex())
    if dest == 0x6497568:
        targets = [(24, 0x47831e0, 'vtable.shim'), (32, 0x4783020, 'call_once_force')]
        require(raw == im.read(dest, 40) == struct.pack('<5Q', 0, 8, 8, 0, 0), 'once vtable')
    else:
        require(SLOT <= dest < SLOT+64 and '7TIMINGS' in sym[0], 'timing registry')
        dest = SLOT
        require(raw == im.read(SLOT, 64) == bytes(56)+struct.pack('<Q', 3), 'static storage')
        targets = [(0, 0x47834c0, 'Default$GT$7default')]
    methods = []
    for (o, k, a, fn), (off, pc, fragment) in zip(refs, targets, strict=True):
        child = u.func(obj, fn)
        require((o, k, a) == (off, 1, 0) and rel[dest+o] == pc and fragment in child[1]
                and helpers.setdefault(pc, child) == child, 'initializer or vtable entry')
        methods.append(dict(offset=off, symbol=stable(child[1]), target=im.exact_fde(pc)))
    return dict(raw=raw.hex(), methods=methods)


def bind(im, rel, u, pc, fn, target, field, dest, helpers):
    off, kind, add, sym = field
    name = stable(sym[0])
    base = SLOT if SLOT <= dest < SLOT+64 else dest
    require(address(pc, target, off) == dest and add == dest-base-4-int(pc == RECORD and off in (310, 730)),
            'destination and addend')
    info = dict(offset=off, address=dest, symbol=name)
    if dest in IMPORTS:
        slot = dest
        if dest == 0x63f0a50:
            stub = im.read(dest, 6)
            slot = displacement(dest, stub, 2)
            require(stub[:2] == b'\xff\x25' and kind == 4, 'unwind PLT')
        else:
            require(kind == 9, 'indirect import')
        require(im.imports[slot] == name == IMPORTS[dest], 'import')
        info.update(import_slot=slot)
    elif dest in GOT or dest in DIRECT:
        if dest in GOT:
            fragment, addr = GOT[dest]
            require(kind == 9 and rel[dest] == addr, 'GOT entry')
        else:
            k, fragment = DIRECT[dest]
            require(kind == k, 'direct reference')
            addr = dest
        require(fragment in name, 'callee identity')
        info.update(target=im.exact_fde(addr))
        if not fragment.startswith('_rjem_'):
            child = u.child(fn, off, fragment)
            require(helpers.setdefault(addr, child) == child, 'same callee')
    else:
        require(kind == 2, 'PC-relative data')
        info.update(data_ref(im, rel, u, fn[0], sym, dest, helpers))
    return info


def controls(pc, fn, info):
    target = bytes.fromhex(info['target'])
    fields = info['relocations']
    mask = set()
    for field, dest in zip(fields, DESTS[pc], strict=True):
        off = field['offset']
        mask.update(range(off, off+4))
        bad = bytearray(target)
        bad[off] ^= 1
        require(compare(fn[3], bad, fields)['relocation_qualified'] and
                address(pc, bad, off) != dest, 'redirected operand')
    for off in set(range(len(target))) - mask:
        bad = bytearray(target)
        bad[off] ^= 1
        require(compare(fn[3], bad, fields)['non_relocation_difference_offsets'] == [off],
                'unmasked mutation')
    return dict(redirects=len(fields), unmasked=len(target)-len(mask))


def tables(im, roots):
    expected = {
        RECORD: [(0, 122, None, 0), (122, 431, 1050, 0), (470, 492, 1024, 0),
                 (492, 754, None, 0), (754, 778, 1050, 0), (778, 968, None, 0),
                 (968, 998, 1050, 0), (998, 1075, None, 0), (1075, 1090, 1092, 1)],
        GROW: [(0, 598, None, 0), (598, 608, 2763, 0), (608, 987, None, 0),
               (987, 997, 2784, 0), (997, 2787, None, 0), (2787, 2797, 2805, 1),
               (2797, 2811, None, 0)],
    }
    ss = sections(im.blob)
    found = {}
    for fde in eh_frame_records(im.blob, ss)[1]:
        pc = fde['start']
        if pc not in roots:
            continue
        fn = roots[pc]
        sec = '.gcc_except_table.'+fn[1]
        raw = fn[0].data[sec]
        length = 64 if pc == RECORD else 52
        require(not list(fn[0].rela(sec)) and len(raw) == length and
                raw == im.read(fde['lsda'], length), 'unmasked exception table')
        rows = [(e['start']-pc, e['end']-pc, e['landing'] and e['landing']-pc, e['action'])
                for e in parse_lsda(im.blob, ss, fde)]
        require(rows == expected[pc], 'protected ranges')
        found[pc] = dict(start=pc, address=fde['lsda'], raw=raw.hex(), rows=rows)
    require(found.keys() == roots.keys(), 'both cleanup tables')
    return list(found.values())


def integrated(im, u):
    older = runpy.run_path(str(PRIOR/'proof.py'))
    frame = older['unique'](u, '10read_bytes28')
    write = older['unique'](u, '11write_timed28')
    update = u.child(frame, 4395, '11Compression6record')
    require(update == u.child(write, 852, '11Compression6record'), 'both compressed frame paths')
    # Recheck the clocks and the codec calls from the earlier poll proof.
    proof = older['native'](im)
    old = json.loads((PRIOR/'records.json').read_text())
    require(old['target_sha256'] == SHA256 and json.loads(json.dumps(proof)) == old['native'],
            'target timing trace')
    calls = []
    for root, first, codec, name, last, diff in [
        (frame, 4018, 4049, 'node115_lz4_decode', 4249, 4303),
        (write, 255, 282, 'compress_prepend_size', 699, 762),
    ]:
        clock = u.child(root, first, '8Timespec3now')
        require(clock == u.child(root, last, '8Timespec3now'), 'codec clock')
        calls.append(dict(name=stable(root[1]), size=len(root[3]), digest=sha(root[3]),
                          edges=[first, codec, last, diff],
                          helpers=[stable(x[1]) for x in (clock, u.child(root, codec, name),
                                                           u.child(root, diff, '12sub_timespec'))]))
    grow = u.child(update, 991, '14reserve_rehash')
    active = {pc: u.child(update, off, name) for pc, off, name in [
        (DRAW, 56, '13sample_one_in'), (HASH, 134, '8hash_one'),
        (NEW, 486, '8Observer3new'), (UPDATE, 771, '8Observer6record')]}
    return update, grow, active, dict(native=proof, polls=calls)


def sampler(im, u, fn, offset):
    previous = HERE.parent/'RE-012-node115-ip-profile'
    old = json.loads((previous/'records.json').read_text())
    checked, = (r for r in old['records'] if r['start'] == DRAW)
    target = im.read(DRAW, 469)
    require(old['target_sha256'] == SHA256 and sha(fn[3]) == checked['source_body_sha256'] and
            sha(target) == checked['target_body_sha256'], 'sampler control')
    rel, fields = runpy.run_path(str(previous/'proof.py'))['checked_sampler'](im, u, fn, target)
    return dict(start=DRAW, end=DRAW+469, symbol=stable(fn[1]), binary=u.binary, source_offset=offset,
                source_size=len(fn[3]), source_body_sha256=sha(fn[3]), target_body_sha256=sha(target),
                target=target.hex(), relocations=rel, bindings=fields, comparison=compare(fn[3], target, rel))


def run(exact, port, threshold, cargo, fixture):
    im = image()
    rel = im.relative()
    u, prod = Probe(exact), Units(cargo, 'lz4-timing')
    full, grow, active, evidence = integrated(im, prod)
    update = select(u.group, '11Compression6record', RECORD)
    result = dict(target_sha256=SHA256, trace=evidence, records=[], supporting=[], unmatched=[],
                  variants=[], exception_tables=tables(im, {RECORD: update, GROW: grow}))
    raw = bytearray()

    def save(group, units, pc, fn):
        record = (sampler(im, units, fn, len(raw)) if pc == DRAW and units is u
                  else row(im, units, pc, fn, len(raw)))
        result[group].append(record)
        raw.extend(fn[3])
        return record

    focused, linked = {}, {}
    for pc, fn, units, helpers in [(RECORD, update, u, focused), (GROW, grow, prod, linked)]:
        info = save('records', units, pc, fn)
        require(info['comparison']['relocation_qualified'], 'unmasked code')
        target = bytes.fromhex(info['target'])
        info['bindings'] = [bind(im, rel, units, pc, fn, target, field, expected, helpers)
                            for field, expected in zip(fn[0].rela(fn[2]), DESTS[pc], strict=True)]
        info['controls'] = controls(pc, fn, info)
    result['summary'] = summarize([r['comparison'] for r in result['records']])
    require(linked[HASH] == active[HASH] and linked[HASH][3] == focused[HASH][3], 'same key bytes')
    require(u.child(focused[GROW], 604, '8hash_one') == focused[HASH] ==
            u.child(focused[GROW], 1028, '8hash_one'), 'focused growth key')
    require(u.child(focused[NEW], 36, 'Utc3now') == u.child(focused[NEW], 109, 'Utc3now') ==
            u.child(focused[UPDATE], 40, 'Utc3now'), 'shared observer clock')
    require(focused[NEW][3] == active[NEW][3] and focused[UPDATE][3] == active[UPDATE][3],
            'observer implementations')
    for owner, helpers in ((u, focused), (prod, linked)):
        for pc, child in helpers.items():
            mismatch = pc in (0x47834c0, GROW, DROP, NEW, UPDATE, 0x5bb59d0)
            r = save('unmatched' if mismatch else 'supporting', owner, pc, child)
            require((r['comparison'] is None if mismatch else r['comparison']['relocation_qualified']),
                    f'helper {pc:#x}')
    # Growth uses a pair destructor. The integrated build inlines Observer drop
    # into the callback, leaving the three frees and two stream offsets shifted.
    thunk = im.read(DROP, 9)
    require(thunk[:5] == bytes.fromhex('4883c708e9') and displacement(DROP, thunk, 5) == 0x47637b0,
            'drop the value at +8')
    callback = linked[DROP]
    require(len(callback[3]) == 144 and
            [callback[3][i] for i in (10, 19, 31, 40, 56, 65)] == [48, 56, 72, 80, 104, 112],
            'three owned allocations')
    require(struct.unpack_from('<I', callback[3], 81)[0] == 0xa0 and
            struct.unpack_from('<I', callback[3], 93)[0] == 0x150 and
            prod.child(callback, 86, 'DailyLiner') == prod.child(callback, 108, 'DailyLiner') ==
            prod.child(callback, 126, 'DailyLiner'), 'both streams and cleanup')
    result['trace']['drop'] = dict(adapter=thunk.hex(), observer=im.exact_fde(0x47637b0))
    for pc, child, n in [(RECORD, full, 1095), (DRAW, active[DRAW], 460)]:
        r = save('variants', prod, pc, child)
        require(r['comparison'] is None and len(child[3]) == n, 'integrated extent')
    # The three direct calls in the crate are each one byte shorter. Do not
    # mask an instruction-form change, even if the same helper body is present.
    require(all(full[3][off-1] == 0xe8 for off in (56, 486, 771)) and
            all(update[3][off-2:off] == b'\xff\x15' for off in (57, 488, 774)), 'call forms')
    for variant, span, changes in [(port, (240, 261), 14), (threshold, (492, 530), 31)]:
        trial = Probe(variant)
        candidate = select(trial.group, '11Compression6record', RECORD)
        r = save('variants', trial, RECORD, candidate)
        diff = r['comparison']['non_relocation_difference_offsets']
        require(r['relocations'] == result['records'][0]['relocations'] and
                len(diff) == changes and min(diff) >= span[0] and max(diff) < span[1], 'order control')
    # Port and direction are selected before any user-facing snapshot.
    require(update[3][431:448] == bytes.fromhex('418d875ef0ffff31c9a9fdff00000f94c1') and
            im.read(0x452ea0, 16) == struct.pack('<dd', 0.001, 0.05), 'threshold selector')
    delta = struct.unpack_from('<i', update[3], 434)[0]
    mask = struct.unpack_from('<I', update[3], 441)[0]
    require([v for v in range(65536) if not (v+delta) & mask] == [4002, 4004], 'special ports')
    factors = struct.unpack('<79d', bytes.fromhex(evidence['native']['factors']))
    require(fixture.read_text().splitlines() == [
        '7 compressed blocks, 7 draws, 5 selected, 7 IP rows, 2 timing keys',
        'Factors '+''.join(str(int(f)) for f in factors)], 'reconstructed in-memory exercise')
    return result, raw.hex()+'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('exact', 'port', 'threshold', 'cargo', 'fixture'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = run(args.exact, args.port, args.threshold, args.cargo, args.fixture)
    for name, data in [('records.json', json.dumps(report, indent=2)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE/name).write_text(data)
        else:
            require((HERE/name).read_text() == data, name+' changed')
    print(SHA256, 'all 65536 ports and 79 configuration factors verified')
    for item in report['records']:
        print(hex(item['start']), item['comparison']['bytes'], item['comparison']['raw_equal_bytes'],
              item['controls'])
    for item in report['exception_tables']:
        print('LSDA', hex(item['address']), len(item['raw'])//2, 'bytes', len(item['rows']), 'ranges')
    for key in ('supporting', 'unmatched', 'variants'):
        for r in report[key]:
            print(key, hex(r['start']), r['end']-r['start'], r['source_size'],
                  r['comparison']['equal_non_relocation_bytes'] if r['comparison'] else 'extent mismatch')
