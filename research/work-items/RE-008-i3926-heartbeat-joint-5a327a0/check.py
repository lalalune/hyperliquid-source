"""Compare both collectors and their shared lookup and allocation paths."""
from pathlib import Path
import json
import runpy
import struct
import sys

ITEMS = Path('research/work-items')
pair = runpy.run_path(str(ITEMS/'RE-008-i3926-heartbeat-pair-5a71d90/census.py'))
uw = pair['uw']
require = pair['require']
digest = pair['digest']
destination = pair['destination']
compare = pair['compare']
SAMPLES, FAULTS, STEP, RESERVE, HIT, CLASSIFY = (
    pair[k] for k in ('SAMPLES', 'FAULTS', 'STEP', 'RESERVE', 'HIT', 'CLASSIFY'))
SEARCH = 0x57f8090
MEMCMP = 0x64dfb50


def memcmp_slot(image):
    section = image.secs['.rela.dyn']
    dyn = list(image._symtab('.dynsym', '.dynstr'))
    data = image.data[section['offset']:section['offset'] + section['size']]
    slot, = [at for at, info, add in struct.iter_unpack('<QQq', data)
             if info & 0xffffffff == 6 and add == 0 and dyn[info >> 32][0] == 'memcmp']
    return slot


def text(image, va, n):
    pos = image._offset('.rodata', va)
    return image.data[pos:pos+n]


def location(image, va):
    size, line, column = struct.unpack_from('<QII', image.data, image._offset('.data.rel.ro', va)+8)
    key = image.slots[va]
    source = int(key, 16) if key.startswith('0x') else image.symbols[key]
    return text(image, source, size).decode(), line, column


def check_search(name, funcs, local, node, im):
    raw, fields = funcs[name]
    pos = local.symbols[name]
    linked = local.body(pos, len(raw))
    target = im.body(SEARCH)
    rels = [r for r, _ in fields]
    placed = bytearray(raw)
    slot = memcmp_slot(local)
    for (r, ref), off in zip(fields, (68, 180, 264, 369, 412), strict=True):
        require(ref == ('symbol', 'memcmp') and r == dict(offset=off, width=4, kind=9, addend=-4), r)
        require(im.operand(SEARCH, off) == MEMCMP and destination(linked, pos, off) == slot, off)
        struct.pack_into('<i', placed, off, MEMCMP-SEARCH-off-4)
        print(hex(SEARCH), off, 'memcmp', hex(MEMCMP), hex(slot))
    score = compare(raw, target, rels)
    require(score['relocation_qualified'] and placed == target and
            compare(linked, target, rels)['relocation_qualified'], name)
    require(len(raw) == node.frame(SEARCH)['range'] == 459 and
            not uw.differences(local.frame(pos), node.frame(SEARCH)), 'search unwind')
    print(hex(SEARCH), name, len(raw), 'raw', score['raw_equal_bytes'], 'unmasked',
          score['equal_non_relocation_bytes'], 'placed and unwind equal', digest(raw))
    return dict(symbol=name, source_body_sha256=digest(raw), relocations=rels, linked_unwind='equal')


def check_callback(va, name, funcs, local, node, im, names):
    folder = ITEMS/('RE-001-node115-foundation-' + ('ema-lookup' if va == HIT else 'latency-status'))
    row, = json.loads((folder/'records.json').read_text(encoding="utf-8"))['records']
    raw, fields = funcs[name]
    target = im.body(va)
    addr = local.symbols[name]
    linked = local.body(addr, len(raw))
    rels = [r for r, _ in fields]
    require(raw == (folder/'bodies.bin').read_bytes() and row['start'] == va, 'prior object')
    require(digest(raw) == row['source_body_sha256'] and digest(target) == row['target_body_sha256'], name)
    for body in raw, linked:
        require(compare(body, target, rels)['relocation_qualified'], name)
    patched = bytearray(raw)
    for (rel, (kind, symbol)), old, ref in zip(fields, row['relocations'], row['operands'], strict=True):
        off = ref['offset']
        require(rel == {k: old[k] for k in rel} and rel['offset'] == off and
                rel['width'] == 4 and rel['addend'] == -4, rel)
        expected = int(ref.get('slot') or ref['destination'], 16)
        require(im.operand(va, off) == expected, ref)
        actual = destination(linked, addr, off)
        if expected == MEMCMP:
            require(rel['kind'] == 9 and symbol == 'memcmp' and actual == memcmp_slot(local), ref)
        elif 'slot' in ref:
            require(rel['kind'] == 9 and node.slots[expected] == ref['destination']
                    and local.slots[actual] == symbol, ref)
        elif 'location' in ref:
            path, line, col = location(node, expected)
            require(f'{path}:{line}:{col}' == ref['location'], ref)
            file, a, b = location(local, actual)
            require(file.endswith('/'+Path(path).name), file)
            print('location', path, line, col, 'probe', Path(file).name, a, b)
        elif 'bytes' in ref or 'text' in ref:
            n = ref.get('bytes') or len(ref['text'])
            require(text(local, actual, n) == text(node, expected, n), ref)
        else:
            require(kind == 'symbol' and local.symbols[symbol] == actual, ref)
            if expected == SEARCH:
                require('binary_search_by' in symbol and names.setdefault(SEARCH, symbol) == symbol, ref)
        if expected in (0x4e395b0, 0x582a220, 0x64e0b18, 0x64e0fc0, 0x64df730):
            label = {0x4e395b0: 'Display', 0x582a220: 'LimitedDisplay', 0x64e0b18: '6report',
                     0x64e0fc0: 'signed_duration_since', 0x64df730: 'panicking5panic'}[expected]
            require(kind == 'symbol' and label in symbol, symbol)
        print(hex(va), off, rel['kind'], hex(expected), hex(actual), kind, symbol)
        struct.pack_into('<i', patched, off, expected-va-off-4)
        require(destination(patched, va, off) == expected, ref)
        damaged = bytearray(patched)
        damaged[off] ^= 1
        require(destination(damaged, va, off) != expected, ref)
    require(patched == target, 'placement')
    try:
        compare(raw[:-1], target, rels)
    except ValueError:
        pass
    else:
        raise ValueError('short callback')
    frame = node.frame(va)
    require(frame['range'] == len(raw) and not uw.differences(frame, local.frame(addr)), 'frame')
    result = compare(raw, target, rels)
    for i in range(len(raw)):
        bad = bytearray(patched)
        bad[i] ^= 1
        inside = any(r['offset'] <= i < r['offset']+4 for r in rels)
        require(compare(bad, target, rels)['relocation_qualified'] == inside, i)
    print(hex(va), name, len(raw), 'raw', result['raw_equal_bytes'], 'unmasked',
          result['equal_non_relocation_bytes'], 'placed and unwind equal', digest(raw))
    return dict(row, symbol=name, relocations=rels, linked_unwind='equal')


def check_faults(path, funcs, local, node, im, names):
    # The pair checker demands the old four extra CFA nops. Keep that
    # build as a negative control and compare the new frame independently.
    control, other = pair['load'](path/'pad')
    name = names[FAULTS]
    prior = pair['evidence'](FAULTS, name, control, other, node, im, {})
    pair['object_frames'](path/'pad', [prior], other)
    raw, fields = funcs[name]
    require((raw, fields) == control[name], 'fault object or relocation changed')
    require(raw == (ITEMS/'RE-008-i3926-heartbeat-collect-5b72830/bodies.bin').read_bytes(),
            'previous fault collector')
    pos = local.symbols[name]
    frame = local.frame(pos)
    require(frame['range'] == len(raw) == 766 and not uw.differences(frame, node.frame(FAULTS)),
            'fault unwind')
    target = im.body(FAULTS)
    linked = local.body(pos, len(raw))
    rels = prior['relocations']
    require(compare(linked, target, rels)['relocation_qualified'], 'fault link')
    placed = bytearray(raw)
    for (r, (kind, sym)), (off, dest) in zip(fields, pair['EDGES'][FAULTS], strict=True):
        require(kind == 'symbol' and r['offset'] == off and im.operand(FAULTS, off) == dest, r)
        actual = destination(linked, pos, off)
        if dest == pair['RESUME']:
            pair['check_resume'](local, actual)
        elif dest in pair['SLOTS']:
            require(local.slots[actual] == sym == names[dest], sym)
        else:
            require(names.setdefault(dest, sym) == sym and actual == local.symbols[sym], sym)
        struct.pack_into('<i', placed, off, dest-FAULTS-off-4)
        print(hex(FAULTS), off, r['kind'], hex(dest), 'local', hex(actual))
    require(placed == target, 'fault placement')
    print(hex(FAULTS), 'raw', prior['comparison']['raw_equal_bytes'], 'unmasked',
          prior['comparison']['equal_non_relocation_bytes'], 'placed and unwind equal',
          'LSDA sites', frame['sites'])
    return dict(symbol=name, source_body_sha256=digest(raw), relocations=rels, linked_unwind='equal')


def run(path):
    node = uw.load_target()
    im = pair['Image'](node.data)
    print('RE-008 #3926 node115', pair['SHA'])
    require(memcmp_slot(node) == MEMCMP, 'memcmp')
    for slot, dest in pair['SLOTS'].items():
        require(node.slots[slot] == hex(dest), hex(slot))
    pair['check_resume'](node, pair['RESUME'])
    funcs, local = pair['load'](path/'both')
    names = {pair['PRODUCE']: 'producer', SAMPLES: funcs['batch'][1][0][1][1]}
    offset, (kind, symbol) = funcs['batch'][1][0]
    start = local.symbols['batch']
    require(kind == 'symbol' and 'spec_from_iter' in symbol and offset['kind'] == 4 and
            destination(local.body(start, len(funcs['batch'][0])), start, offset['offset']) ==
            local.symbols[symbol], 'batch to collector')
    require(im.at(0x4d55b90, 1) == b'\xe8' and im.operand(0x4d55b90, 1) == SAMPLES, 'target batch')
    require(im.at(0x2e0a7f5, 2) == b'\xff\x15' and im.operand(0x2e0a7f5, 2) == 0x64e8718, 'owner')
    require(im.at(0x4d553cc, 1) == b'\xe8' and im.operand(0x4d553cc, 1) == FAULTS,
            'fault builder')
    names[FAULTS], = [n for n, obj in funcs.items() if obj and 'spec_from_iter' in n
                      and 'status8classify' in str(obj[1])]
    rows = []
    for va in (pair['PRODUCE'], SAMPLES, FAULTS, STEP, RESERVE, 0x5963650):
        if va == FAULTS:
            rows.append(check_faults(path, funcs, local, node, im, names))
            continue
        if va == STEP:
            # The older reader expects numeric file pointers. Resolve only these named
            # aliases and cross-check their path and position before delegating.
            addr = local.symbols[names[va]]
            step = local.body(addr, len(funcs[names[va]][0]))
            for off, dest in pair['EDGES'][STEP]:
                if dest in pair['LOCATIONS']:
                    slot = destination(step, addr, off)
                    require(location(node, dest) == location(local, slot), 'iterator location')
                    if local.slots[slot] in local.symbols:
                        local.slots[slot] = hex(local.symbols[local.slots[slot]])
        rows.append(pair['evidence'](va, names[va], funcs, local, node, im, names))
    require('status8classify' in names[CLASSIFY], 'fault callback')
    for va in (HIT, CLASSIFY):
        rows.append(check_callback(va, names[va], funcs, local, node, im, names))
    rows.append(check_search(names[SEARCH], funcs, local, node, im))
    for va in (pair['BUILD'], pair['CONSUME']):
        print('unmatched', hex(va), len(funcs[names[va]][0]), len(im.body(va)))
    pair['object_frames'](path/'both', rows, local)
    require(len(rows) == 9 and sum(len(funcs[r['symbol']][0]) for r in rows) == 4595,
            'extent census')
    print('nine complete FDEs, 4595 bytes, fields', sum(len(r['relocations']) for r in rows))
    for folder in ('both', 'primary', 'j10', 'j25'):
        functions, image = pair['load'](path/folder)
        lengths = []
        for key in ('project3hit', 'status8classify', 'VecDeque'):
            name, = [n for n in functions if key in n and (key != 'VecDeque' or 'binary_search_by' in n)]
            body, refs = functions[name]
            lengths.append(len(body))
            print(folder, key, len(body), digest(body))
        for key in ('project3hit', 'status8classify'):
            n, = [n for n, o in functions.items() if o and 'spec_from_iter' in n and key in str(o[1])]
            body, refs = functions[n]
            lengths.append(len(body))
            print(folder, key, 'collector', len(body), digest(body))
            for r, (_, target) in refs:
                if key in target or 'finish_grow' in target or 'do_reserve_and_handle' in target:
                    start = image.symbols[n]
                    require(destination(image.body(start, len(body)), start, r['offset']) ==
                            image.symbols[target], target)
                    print(r['offset'], target)
        require(lengths == {'both': [568, 1194, 459, 558, 766],
                            'primary': [269, 908, 459, 558, 766],
                            'j10': [568, 1194, 459, 605, 825],
                            'j25': [568, 1194, 459, 558, 825]}[folder], lengths)


if __name__ == '__main__':
    run(Path(sys.argv[1]))
