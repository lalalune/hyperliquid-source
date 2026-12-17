"""RE-012 | Per-IP guard handoff, timing, cleanup and contended lock on Linux x86-64 #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PRUNE = HERE.parent/'RE-012-node115-ip-prune'
PROFILE = HERE.parent/'RE-012-node115-ip-profile'
sys.path.insert(0, str(PRUNE))
import registry
from replay import SHA256, Units, compare, displacement, image, require, row, sha, stable, summarize
from abci_greeting_115 import eh_frame_records, parse_lsda, sections

TIMED, SLOT, RING, SLOW = 0x47849c0, 0x476fb90, 0x476ad70, 0x5bb59d0
RESULT, TUPLE, UNWIND = 0x4783760, 0x4783880, 0x63f0a50
NOW, SUB, CLEAN, ARC = 0x5c842e0, 0x5c84210, 0x64df4c0, 0x64e21f8
WAIT, UNLOCK = 0x64e01f8, 0x64e0f38
REFUND = [0x5ce5310, ARC, WAIT, ARC, UNWIND, CLEAN]
SECONDS = [0x451210, 0x450170, 0x458d50, 0x459010]
# Fields 44 and 52 jointly describe a single TLS relaxation.
OPERANDS = {
    SLOT: [0x64df480, 0x475dfa0, RING, 0x64df480, 0x459b18, 0x64df6c8, 0x44080e, 0x64c5c68,
           0x64df6b8, 0x64df490, 0x7e142e, 0x6496530, 0x64df770, 0x64df490, 0x4585c0,
           0x6496158, 0x64df730, ARC, CLEAN, ARC, UNWIND, CLEAN],
    TIMED: [NOW, NOW, SUB, *SECONDS, 0x64e0990, 0x64e0008, 0x476c260, 0x476bf70, SLOT,
            ARC, NOW, SUB, *SECONDS, 0x64e1028, WAIT, UNLOCK, TUPLE, CLEAN, RESULT, UNLOCK,
            CLEAN, UNWIND, UNLOCK, CLEAN],
    RESULT: REFUND, TUPLE: REFUND,
    RING: [0x64eb160, 0x476b880, 0x476b880, 0x7e1412, 0x64964d0, 0x64df6b8, ARC, UNWIND, CLEAN],
    SLOW: [None, None, 0x64ec148, 0x64bd520, 0x64ec150, 0x64ec158, 0x64ec160, 0x64e1558, 0x64e06b8,
           0x64ec168, 0x5bb5130, 0x64ec170, 0x64ec150, 0x64ec150, NOW, SUB, 0x64e06b8, 0x64ec160,
           0x64ec150, 0x64ec158, 0x64ec150, 0x64ec150, 0x64bd508, 0x64e0820, 0x64bd4f0, 0x64df848,
           0x64bd538, 0x64df620, 0x64ec168, UNWIND],
}
DIRECT = {
    0x475dfa0: '16insert_recursing', RING: '10insert_mut',
    NOW: '8Timespec3now', SUB: '8Timespec12sub_timespec', 0x476c260: '5prune',
    0x476bf70: 'L1Map', SLOT: '15local_semaphore', 0x5ce5310: '18add_permits_locked',
    RESULT: 'drop_in_place$LT$core..result..Result', TUPLE: 'drop_in_place$LT$$LP$core..result..Result',
    0x476b880: '9wrap_copy', 0x5bb5130: '16get_or_init_slow',
}
GOT = {
    0x64df6c8: ('7Display3fmt', 0x1689420), 0x64df490: ('18handle_alloc_error', 0x141e251),
    0x64df770: ('13expect_failed', 0x1680bd0), 0x64df730: ('5panic', 0x1680e60),
    0x64e0990: ('Utc3now', 0x1629690), 0x64e0008: ('7Cadence4tick', 0x154ce40),
    0x64e1028: ('13sample_one_in', 0x1562120), ARC: ('9drop_slow', 0x5ce88c0),
    WAIT: ('RawMutex9lock_slow', SLOW), UNLOCK: ('RawMutex11unlock_slow', 0x5bb5650),
    CLEAN: ('16panic_in_cleanup', 0x1680cab), 0x64eb160: ('4grow', 0x476b660),
    0x64df6b8: ('9panic_fmt', 0x1680e80), 0x64ec150: ('WordLock11unlock_slow', 0x5bb66b0),
    0x64ec158: ('16create_hashtable', 0x5bb6400), 0x64ec160: ('WordLock9lock_slow', 0x5bb6790),
    0x64ec170: ('ThreadData3new', 0x5bb6070), 0x64e0820: ('panic_const_shr_overflow', 0x1681e20),
    0x64df848: ('panic_const_sub_overflow', 0x1681e40), 0x64df620: ('panic_bounds_check', 0x1680cbf),
}
GLOBALS = {0x64ec148: ('HASHTABLE', 0x64fff28), 0x64ec168: ('NUM_THREADS', 0x64fff20)}
LOCATIONS = {0x64964d0: (2431, 9), 0x64bd520: (363, 23), 0x64bd508: (352, 5),
             0x64bd4f0: (352, 45), 0x64bd538: (390, 23)}
LITERALS = dict(zip(SECONDS, (16, 16, 8, 8))) | {
    0x7e1412: 19, 0x459b18: 8, 0x44080e: 61, 0x7e142e: 20, 0x4585c0: 32,
}


def landing_sites(im):
    primary = {0x4784a0f: 0x4784caf, 0x4784a38: 0x4784caf, 0x4784a99: 0x4784cd0,
               0x4784aa8: 0x4784cd0, 0x4784abd: 0x4784cd0, 0x4784ae0: 0x4784cd0,
               0x4784aee: 0x4784cd0, 0x4784b66: 0x4784cd0, 0x4784b80: 0x4784ca0,
               0x4784ba4: 0x4784ca0, 0x4784c35: 0x4784c8b, 0x4784c93: 0x4784c9a,
               0x4784ca8: 0x4784cca, 0x4784cc2: 0x4784cca, 0x4784ceb: 0x4784cf3}
    wanted = {
        TIMED: primary,
        SLOT: {0x476fc7d: None, 0x476fcbe: None, 0x476fe15: 0x476fe52, 0x476fe30: 0x476fe38},
        RING: {0x476ad99: 0x476ae74, 0x476ade1: 0x476ae74, 0x476ae16: 0x476ae74,
               0x476ae6c: 0x476ae74, 0x476ae88: 0x476ae96},
        RESULT: {0x4783791: 0x47837c3, 0x47837bb: 0x47837c3, 0x47837d2: 0x47837e0},
        TUPLE: {0x47838b1: 0x47838e3, 0x47838db: 0x47838e3, 0x47838f2: 0x4783900},
    }
    secs = sections(im.blob)
    rows = []
    for fde in eh_frame_records(im.blob, secs)[1]:
        pc = fde['start']
        if pc not in wanted:
            continue
        require(im.exact_fde(pc) == (pc, fde['end']), 'LSDA extent')
        entries = parse_lsda(im.blob, secs, fde)
        for site, dest in wanted[pc].items():
            r, = (x for x in entries if x['start'] <= site < x['end'])
            action = int(dest in (0x4784c9a, 0x4784cca, 0x4784cf3, 0x476ae96, 0x47837e0, 0x4783900))
            require((r['landing'], r['action']) == (dest, action)
                    and im.read(site, 1) in (b'\xe8', b'\xff'), f'cleanup {site:#x}')
            rows.append(dict(r, function=pc, site=site, raw=r['raw'].hex()))
    require(len(rows) == sum(map(len, wanted.values())), 'missing call sites')
    return rows


def bind(im, u, pc, fn, body, rel, dest):
    off, k, a, sym = rel
    name = stable(sym[0])
    out = dict(offset=off, symbol=name, operand=dest)
    require(a == -4, 'PC-relative addend')
    if dest is None:
        require(pc == SLOW and (off, k) in ((44, 19), (52, 4)), 'TLS pair')
        if off == 44:
            require('with_thread_data11THREAD_DATA' in name and sym[4] == 6, 'thread key')
        else:
            require(name == '__tls_get_addr', 'TLS resolver')
        require(body[40:56].hex() == '64488b042500000000488d8028fbffff', 'TLS static offset')
        out.update(thread_offset=-0x4d8, target=body[40:56].hex(), source=fn[3][40:56].hex())
        return out
    require(displacement(pc, body, off) == dest, f'operand {pc:#x}+{off}')
    if dest in DIRECT or dest in GOT:
        if dest in GOT:
            fragment, target = GOT[dest]
            require(k == 9 and im.relative()[dest] == target, 'GOT')
        else:
            fragment, target = DIRECT[dest], dest
            require(k == 4, 'PLT32')
        child = u.child(fn, off, fragment)
        out.update(target=im.exact_fde(target), child_size=len(child[3]), child_sha256=sha(child[3]))
    elif dest == 0x64df480:
        require(k == 9 and name == '_rjem_malloc' and im.relative()[dest] == 0x6355830,
                'allocator name and GOT')
        out.update(target=im.exact_fde(0x6355830))
    elif dest in GLOBALS:
        fragment, target = GLOBALS[dest]
        obj, sec, pos = u.data(fn[0], sym)
        bss = im.named['.bss']
        require(k == 9 and fragment in name and im.relative()[dest] == target and
                sec.startswith('.bss.') and obj.data[sec][pos:] == bytes(8) and
                bss['address'] <= target <= bss['address']+bss['size']-8, 'parking global')
        out.update(address=target, size=8)
    elif dest in (0x64e1558, 0x64e06b8, UNWIND):
        slot = dest
        if dest == UNWIND:
            stub = im.read(dest, 6)
            require(k == 4 and stub[:2] == b'\xff\x25', 'unwind PLT')
            slot = displacement(dest, stub, 2)
        else:
            require(k == 9, 'import operand')
        require(im.imports[slot] == name, 'ELF import')
        out.update(slot=slot)
    else:
        require(k == 2, 'data operand')
        obj, sec, pos = u.data(fn[0], sym)
        value = obj.data[sec][pos:]
        if dest in LITERALS:
            n = LITERALS[dest]
            require(value[:n] == im.read(dest, n), 'literal')
            out['value'] = value[:n].hex()
        else:
            path, line, col = im.location(dest, im.relative())
            zero, length, sr, sc = struct.unpack('<QQII', value)
            ref, = obj.rela(sec)
            paths, s, p = u.data(obj, ref[3])
            p += ref[2]
            source = paths.data[s][p:p+length].decode()
            require(zero == 0 and ref[:2] == (0, 1), 'source location reference')
            if dest == 0x6496530:
                # The reconstructed map lives in a single module. Preserve
                # this actual data mismatch, including the two line numbers.
                require((path, line, col) == ('base/src/l1_map/entry.rs', 64, 17) and
                        source.endswith('/node115-base/src/l1_map.rs') and (sr, sc) == (165, 63),
                        'map bounds locations')
                out.update(node=[path, line, col], rebuilt=['node115-base/src/l1_map.rs', sr, sc])
                return out
            if dest == 0x64c5c68:
                suffix = 'src/sync/batch_semaphore.rs'
                require('tokio-1.52.3/' in source and '/tokio/' in path, 'Tokio location')
                coords = (141, 9)
            elif dest == 0x6496158:
                suffix, coords = 'library/alloc/src/collections/btree/node.rs', (670, 9)
            elif dest == 0x64964d0:
                suffix, coords = 'library/alloc/src/collections/vec_deque/mod.rs', LOCATIONS[dest]
            else:
                suffix, coords = 'src/parking_lot.rs', LOCATIONS[dest]
                require('parking_lot_core-0.9.12/' in source and '/parking_lot_core/' in path,
                        'parking location')
            require(path.endswith(suffix) and source.endswith(suffix) and
                    (sr, sc) == (line, col) == coords, 'location')
            out.update(shared_suffix=suffix, line=line, column=col)
    return out


def trace(im, u, timed):
    # The target inlines the tree operation in SLOT. Our current SLOT still
    # has a separate 366-byte call on that arm. Follow both to their children.
    slot = u.child(timed, 303, '15local_semaphore')
    vacant = u.child(slot, 175, 'VacantEntry')
    ring = u.child(slot, 245, '10insert_mut')
    tree = u.child(vacant, 97, '16insert_recursing')
    edges = []
    for site, dest, path in [(0x476fc7d, 0x475dfa0, [175, 97]), (0x476fcbe, RING, [245])]:
        call = im.read(site, 5)
        require(im.fde(site)[0] == SLOT and call[0] == 0xe8 and displacement(site, call, 1) == dest,
                'insertion edge')
        edges.append(dict(site=site, code=call.hex(), target=im.exact_fde(dest), path=path))
    previous = json.loads((PRUNE/'records.json').read_text())
    queue = {0x476c260: u.child(timed, 254, '5prune'), 0x476bf70: u.child(timed, 289, '5entry'),
             0x475dfa0: tree}
    for r in previous['records']:
        pc = r['start']
        fn = queue[pc]
        info = row(im, u, pc, fn, r['source_offset'])
        info['bindings'] = [registry.bind(im, u, fn, pc, bytes.fromhex(info['target']), rel, queue)
                            for rel in fn[0].rela(fn[2])]
        require(json.loads(json.dumps(info)) == r, f'prior registry record {pc:#x}')
    require(len(queue) == 24 and len(previous['records']) == 23 and
            queue[0x5ce88c0] == u.child(timed, 424, '9drop_slow'), 'registry graph')
    old = json.loads((PROFILE/'records.json').read_text())
    sampler, = (r for r in old['records'] if r['start'] == 0x1562120)
    require(sha(u.child(timed, 631, 'sample_one_in')[3]) == sampler['source_body_sha256'], 'sampler replay')
    for off, fragment in [(724, '$C$f64$C$f64$RP$'), (745, 'Result$LT$')]:
        release = u.child(timed, off, 'TryAcquireError')
        require(fragment in release[1] and ('f64' in release[1]) == (off == 724), 'tuple or result')
        for arc in [73, 116]:
            require(u.child(release, arc, '9drop_slow') == queue[0x5ce88c0], 'permit cleanup')
    require(u.child(ring, 114, 'wrap_copy') == u.child(ring, 167, 'wrap_copy'), 'ring copy')
    context = dict(edges=edges, registry=previous['summary'], sampler=sampler['source_body_sha256'],
                   vacant=dict(symbol=stable(vacant[1]), code=vacant[3].hex()))
    funcs = {TIMED: timed, TUPLE: u.child(timed, 724, 'drop_in_place'),
             RESULT: u.child(timed, 745, 'drop_in_place'), RING: ring, SLOW: u.child(timed, 688, 'lock_slow')}
    support = {0x476b660: u.child(ring, 43, '4grow'), 0x476b880: u.child(ring, 114, 'wrap_copy'),
               NOW: u.child(timed, 50, 'Timespec'), SUB: u.child(timed, 121, 'Timespec')}
    missing = {SLOT: slot, 0x154ce40: u.child(timed, 234, '7Cadence4tick'),
               0x1629690: u.child(timed, 219, 'Utc3now'),
               0x5ce5310: u.child(funcs[RESULT], 50, 'add_permits_locked')}
    return context, funcs, support, missing


def checked(im, u, pc, fn, offset):
    if pc != SLOW:
        info = row(im, u, pc, fn, offset)
    else:
        end = im.exact_fde(pc)[1]
        target = im.read(pc, end-pc)
        fields = [dict(offset=o, kind=k, addend=a) for o, k, a, _ in fn[0].rela(fn[2])]
        require(fields[:2] == [dict(offset=44, kind=19, addend=-4), dict(offset=52, kind=4, addend=-4)],
                'TLS fields')
        fields[0]['relaxation'] = 'tlsgd-gd-le'
        info = dict(start=pc, end=end, target=target.hex(), target_body_sha256=sha(target),
                    binary=u.binary, symbol=stable(fn[1]), source_offset=offset, source_size=len(fn[3]),
                    source_body_sha256=sha(fn[3]), relocations=fields, comparison=compare(fn[3], target, fields))
    require(info['comparison']['relocation_qualified'], f'body {pc:#x}')
    target = bytes.fromhex(info['target'])
    pairs = list(zip(fn[0].rela(fn[2]), OPERANDS[pc], strict=True))
    info['bindings'] = [bind(im, u, pc, fn, target, rel, dest) for rel, dest in pairs]
    skip = {i for (o, _, _, _), _ in pairs for i in range(o, o+4)}
    if pc == SLOW:
        skip.update(range(40, 56))
    for i in set(range(len(target))) - skip:
        bad = bytearray(target)
        bad[i] ^= 1
        require(not compare(fn[3], bad, info['relocations'])['relocation_qualified'], 'mutation')
    for rel, dest in pairs:
        bad = bytearray(target)
        bad[rel[0]] ^= 1
        try:
            bind(im, u, pc, fn, bytes(bad), rel, dest)
        except ValueError:
            continue
        raise ValueError('redirected operand accepted')
    if pc == SLOW:
        for i in range(40, 56):
            bad = bytearray(target)
            bad[i] ^= 1
            try:
                if i < 52:
                    compare(fn[3], bytes(bad), fields)
                else:
                    bind(im, u, pc, fn, bytes(bad), *pairs[1])
            except ValueError:
                continue
            raise ValueError('accepted modified TLS instruction')
    return info


def root(u):
    n, = (name for name in u.all if '5PerIp13timed_acquire' in name and not name.startswith('.'))
    return u.func(None, (n, '', 0, 0, 2))


def run(directory, insertion):
    im = image()
    u = Units(directory, 'ip-admission')
    timed = root(u)
    context, funcs, support, missing = trace(im, u, timed)
    # The 3-unit partition inlines std's insert_entry into the semaphore
    # operation, but also moves more code into the unrelated map lookup.
    alt = Units(insertion, 'ip-admission')
    other = root(alt)
    slot = alt.child(other, 303, '15local_semaphore')
    require(timed[3] == other[3], 'timed path changed with partition')
    require(alt.child(slot, 303, 'insert_mut')[3] == funcs[RING][3], 'ring in both builds')
    require(alt.child(slot, 238, 'insert_recursing')[3] ==
            u.child(u.child(missing[SLOT], 175, 'VacantEntry'), 97, 'insert_recursing')[3],
            'tree in both builds')
    for off in (694, 722):
        require(alt.child(slot, off, '9drop_slow') == alt.child(other, 424, '9drop_slow'),
                'slot refund')
    funcs[SLOT] = slot
    missing[0x476bf70] = alt.child(other, 289, '5entry')
    result = dict(target_sha256=SHA256, unwind=landing_sites(im), context=context,
                  records=[], supporting=[], unmatched=[])
    lines, offset = [], 0
    for label, group in [('records', funcs), ('supporting', support), ('unmatched', missing)]:
        for pc, fn in group.items():
            alternate = (label == 'records' and pc == SLOT) or pc == 0x476bf70
            units = alt if alternate else u
            info = (checked(im, units, pc, fn, offset) if label == 'records'
                    else row(im, units, pc, fn, offset))
            info['driver_units'] = 3 if alternate else 15
            if label == 'unmatched':
                require(info['comparison'] is None, 'recheck helper extents')
            else:
                require(info['comparison']['relocation_qualified'], 'full body match')
            result[label].append(info)
            lines.append(fn[3].hex())
            offset += len(fn[3])
    result['summary'] = summarize([r['comparison'] for r in result['records']])
    result['controls'] = dict(unmasked=result['summary']['non_relocation_bytes'],
                              redirects=sum(map(len, OPERANDS.values())), tls_sequence=16)
    return result, '\n'.join(lines)+'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('insertion', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result, raw = run(args.directory, args.insertion)
    for name, data in [('records.json', json.dumps(result, indent=2)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE/name).write_text(data)
        else:
            require((HERE/name).read_text() == data, name+' differs')
    print(SHA256, result['summary'], result['controls'])
    print(len(result['unwind']), 'unwind sites', result['context']['registry']['windows'], 'registry rechecks')
    for group in ('records', 'supporting', 'unmatched'):
        for r in result[group]:
            print(group, hex(r['start']), r['end']-r['start'], r['source_size'],
                  (r['comparison'] or {}).get('raw_equal_bytes', 'extent mismatch'))
