"""RE-012. Follow #115 admission pruning and lookup into both L1Map representations."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
from replay import SHA256, Units, compare, displacement, image, require, row, stable, summarize

# Check the full relocation symbol before removing Rust hash suffixes in the report.
DIRECT = {
    0x476aea0: '10retain_mut', 0x477c880: 'SpecFromIter', 0x4766fc0: 'BTreeMap',
    0x4765b30: 'ExtractIf', 0x476b4e0: '16binary_search_by', 0x4765e70: 'FromIterator',
    0x476bc90: 'VecDeque', 0x4761160: '14find_key_index', 0x476a970: 'drop_in_place',
    0x47668c0: '10dying_next', 0x4787e90: 'do_reserve_and_handle', 0x47670a0: 'IntoIter',
    0x4766190: 'drop_in_place', 0x477c4a0: 'drop_in_place', 0x4760ed0: '18remove_kv_tracking',
    0x476aa10: '16binary_search_by', 0x4787da0: '11finish_grow', 0x4760340: '14remove_leaf_kv',
    0x475ed00: '15bulk_steal_left', 0x475f000: '16bulk_steal_right',
}
GOT = {
    0x64df570: ('slice_index_fail', 0x16817e0), 0x64df490: ('handle_alloc_error', 0x141e251),
    0x64e21f8: ('9drop_slow', 0x5ce88c0), 0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64df4c0: ('panic_in_cleanup', 0x1680cab), 0x64df730: ('9panicking5panic', 0x1680e60),
    0x64df830: ('unwrap_failed', 0x1680c10), 0x64df498: ('12handle_error', 0x141e264),
    0x64df480: ('_rjem_malloc', 0x6355830), 0x64df580: ('_rjem_rallocx', 0x635a790),
    0x64df588: ('_rjem_realloc', 0x635a7a0), 0x64df590: ('_rjem_mallocx', 0x63577f0),
    0x64df6b8: ('panic_fmt', 0x1680e80),
}
LOCATIONS = {
    0x6496200, 0x6496218, 0x6496230, 0x6496140, 0x64961a0, 0x6496170, 0x6496188,
    0x64964e8, 0x64963c8, 0x64963f8, 0x64962d8, 0x64961e8, 0x64961b8, 0x64962f0,
    0x6496128, 0x64961d0, 0x6496278, 0x6496248, 0x6496260, 0x64962c0, 0x6496290, 0x64962a8,
}
STRINGS = {
    0x7e053f, 0x7e0489, 0x4585c0,
    0x457ee0, 0x7e0650, 0x7e0517, 0x7e04b9, 0x7e06de, 0x7e04f6, 0x7e05ce, 0x7e0574,
    0x7e05a7, 0x7e05f6, 0x7e0628,
}


def bind(im, units, fn, pc, data, field, queue):
    off, k, add, sym = field
    address = displacement(pc, data, off)
    require(add == -4, 'displacement basis')
    name = stable(sym[0])
    out = dict(offset=off, symbol=name, address=address)
    if address in DIRECT:
        require(k == 4 and DIRECT[address] in name, f'direct {address:#x} {name}')
        child = units.func(fn[0], sym)
        require(address not in queue or queue[address] == child, 'inconsistent callee')
        queue[address] = child
        out['destination'] = im.exact_fde(address)
    elif address in GOT:
        fragment, target = GOT[address]
        require(k == 9 and fragment in name and im.relative()[address] == target, 'GOT')
        out['destination'] = im.exact_fde(target)
        if target == 0x5ce88c0:
            # Arc<Semaphore>, including the two reference counts, occupies 56 bytes.
            child = units.func(fn[0], sym)
            require(b'\xbe\x38\x00\x00\x00' in child[3], 'semaphore allocation')
            require(target not in queue or queue[target] == child, 'Arc drop specialization')
            queue[target] = child
    elif address in (0x64df568, 0x64df508, 0x63f0a50):
        slot = address
        if address == 0x63f0a50:
            stub = im.read(address, 6)
            require(k == 4 and stub[:2] == b'\xff\x25', 'unwind PLT')
            slot = displacement(address, stub, 2)
        else:
            require(k == 9, 'memory import')
        require(im.imports[slot] == name, 'dynamic import')
        out['import_slot'] = slot
    else:
        require(k == 2 and address in LOCATIONS | STRINGS, f'data {address:#x} {name}')
        obj, sec, pos = units.data(fn[0], sym)
        value = obj.data[sec][pos:]
        require(value and value == im.read(address, len(value)), f'constant {address:#x}')
        if address in LOCATIONS:
            ref, = obj.rela(sec)
            require(len(value) == 24 and ref[:2] == (0, 1) and ref[2] >= 0, 'file reference')
            files, path_sec, at = units.data(obj, ref[3])
            at += ref[2]
            path, line, column = im.location(address, im.relative())
            n = int.from_bytes(value[8:16], 'little')
            require(files.data[path_sec][at:at+n] == im.read(im.relative()[address], n), 'source path')
            out.update(path=path, line=line, column=column)
        else:
            out['literal'] = value.decode()
    return out


def roots(im, units):
    (name,) = (n for n in units.all if '5PerIp13timed_acquire' in n and not n.startswith('.'))
    (definition,) = units.all[name]
    obj, sec, v, z, kind = definition
    require(v == 0 and z == len(obj.data[sec]) and kind == 2, 'timed attempt')
    fn = obj, name, sec, obj.data[sec]
    queue, calls = {}, []
    for site, dest, off, part in [(0x4784abd, 0x476c260, 237, '5prune'),
                                  (0x4784ae0, 0x476bf70, 261, 'L1Map')]:
        call = im.read(site, 5)
        require(im.fde(site)[0] == 0x47849c0 and call[0] == 0xe8
                and displacement(site, call, 1) == dest, 'admission edge')
        queue[dest] = units.child(fn, off, part)
        calls.append(dict(site=site, code=call.hex(), target=dest, source_offset=off,
                          parent=stable(name), child=stable(queue[dest][1])))
    return queue, calls, fn


def prior(im, units):
    queue, calls, _ = roots(im, units)
    prune = queue[0x476c260]
    retain = units.child(prune, 113, '6retain')
    old = row(im, units, 0x476c260, prune, 0)
    ring = row(im, units, 0x476aea0, retain, len(prune[3]))
    original = HERE.parent / 'RE-012-node115-admission-diagnostics'
    pinned, = (r for r in json.loads((original/'records.json').read_text())['records']
               if r['start'] == 0x476c260)
    require(old['source_body_sha256'] == pinned['source_body_sha256'] and
            old['source_size'] == 682 and old['comparison'] is None, 'old prune')
    occupied = {i for off, *_ in retain[0].rela(retain[2]) for i in range(off, off+4)}
    diff = [i for i, (a, b) in enumerate(zip(retain[3], bytes.fromhex(ring['target'])))
            if i not in occupied and a != b]
    require(diff == [102, 103, 227, 228, 229] and not ring['comparison']['relocation_qualified'],
            'old borrow mismatch')
    return dict(target_sha256=SHA256, calls=calls, records=[old, ring], outside_fields=diff,
                rebuilt=[prune[3].hex(), retain[3].hex()])


def run(im, units):
    queue, calls, timed = roots(im, units)
    # The node outlines the entire occupied/vacant dispatch. This build
    # outlines only the vacant tree operation and inlines the ring dispatch.
    vacant = units.child(timed, 486, 'VacantEntry')
    queue[0x475dfa0] = units.child(vacant, 97, '16insert_recursing')
    ring = units.child(timed, 571, '10insert_mut')
    for site, dest, caller in [(0x4784aee, 0x476fb90, 0x47849c0),
                               (0x476fc7d, 0x475dfa0, 0x476fb90),
                               (0x476fcbe, 0x476ad70, 0x476fb90)]:
        op = im.read(site, 5)
        require(im.fde(site)[0] == caller and op[0] == 0xe8 and displacement(site, op, 1) == dest,
                'entry insertion edge')
        calls.append(dict(site=site, caller=caller, target=dest, instruction=op.hex()))
    _, end = im.exact_fde(0x476fb90)
    insertion = dict(target=im.read(0x476fb90, end-0x476fb90).hex(), vacant=vacant[3].hex(),
                     tree_path=[486, 97], ring_path=[571], tree_symbol=stable(queue[0x475dfa0][1]),
                     ring_symbol=stable(ring[1]), vacant_symbol=stable(vacant[1]))
    report = dict(target_sha256=SHA256, calls=calls, insertion=insertion, records=[], unmatched=[])
    raw, offset, tested, redirected = [], 0, 0, 0
    visited = set()
    while set(queue) - visited:
        pc = next(p for p in queue if p not in visited)
        visited.add(pc)
        fn = queue[pc]
        obj, _, sec, src = fn
        info = row(im, units, pc, fn, offset)
        raw.append(src.hex()+'\n')
        offset += len(src)
        if pc == 0x4765e70:
            require(len(src) == 419 and info['end']-pc == 420, 'promotion extent')
            report['unmatched'].append(info)
            continue
        require(info['comparison'] and info['comparison']['relocation_qualified'], f'body {pc:#x}')
        target = bytes.fromhex(info['target'])
        rel = list(obj.rela(sec))
        info['bindings'] = [bind(im, units, fn, pc, target, field, queue) for field in rel]
        report['records'].append(info)
        masks = info['relocations']
        occupied = {i for o, *_ in rel for i in range(o, o+4)}
        for i in range(len(src)):
            if i not in occupied:
                bad = bytearray(target)
                bad[i] ^= 1
                require(not compare(src, bad, masks)['relocation_qualified'], 'changed instruction')
                tested += 1
        for field in rel:
            bad = bytearray(target)
            bad[field[0]] ^= 1
            require(compare(src, bad, masks)['relocation_qualified'], 'mask extent')
            try:
                bind(im, units, fn, pc, bad, field, {})
            except ValueError:
                redirected += 1
            else:
                raise ValueError('redirected operand accepted')
    require(visited == set(DIRECT) | {0x476c260, 0x476bf70, 0x5ce88c0, 0x475dfa0}, 'incomplete traversal')
    for pc, fn in [(0x47849c0, timed), (0x476ad70, ring)]:
        info = row(im, units, pc, fn, offset)
        require(info['comparison'] is None, 'recheck insertion path')
        report['unmatched'].append(info)
        raw.append(fn[3].hex()+'\n')
        offset += len(fn[3])
    report['summary'] = summarize([r['comparison'] for r in report['records']])
    report['controls'] = dict(unmasked=tested, redirected=redirected)
    return report, ''.join(raw)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--prior', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    im, units = image(), Units(args.directory, 'ip-admission')
    if args.prior:
        result = prior(im, units)
        files = {'prior.json': json.dumps(result, indent=2, sort_keys=True)+'\n'}
    else:
        result, raw = run(im, units)
        files = {'records.json': json.dumps(result, indent=2, sort_keys=True)+'\n', 'rebuilt.hex': raw}
    for name, contents in files.items():
        if args.write:
            (HERE/name).write_text(contents)
        else:
            require(contents == (HERE/name).read_text(), name + ' differs')
    print(SHA256, result.get('summary'), result.get('controls', result.get('outside_fields')))
    for item in result['records'] + result.get('unmatched', []):
        print(hex(item['start']), item['end'] - item['start'], item['source_size'],
              item['comparison']['raw_equal_bytes'] if item['comparison'] else 'extent mismatch')
