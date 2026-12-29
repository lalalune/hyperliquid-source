"""Replay the compiler / #115 comparison without executing either image."""
import argparse
from collections import Counter
import copy
from pathlib import Path
import struct
import sys

from evidence import (ARC, BASE, CTOR, DROP, GETTER, GLUE1, GLUE2, GUARD, HERE, INIT, LITERALS,
                      LOCAL, MUT, NAMES, NODE, ONCE, PARK_LOC, PARK_SLOTS, ROOT, SHIM, SLOW,
                      SLOW_MUTEX, STATE, STRICT, TIMESPEC, TIME_LOC, UNLOCK,
                      TARGET, TREE, VTABLE, Image, anchors, capture, check, digest, extent, json,
                      linked, location, placement, read, registration, relative, source)

sys.path.insert(0, str(HERE.parent / 'RE-009-i3910-staging-word'))
from staging_source import PUBLISH, original
import release
import transition

sys.path.insert(0, str(ROOT / 'tools'))
from unwind_compare_115 import program_end

COORDS = {0x63fe390: (54, 26), 0x63fe3a8: (52, 13), 0x63fe408: (76, 13),
          0x63fe438: (23, 9), 0x6408bd0: (34, 9)}
MATRIX = {'selected': (1, 2364, 1401, 231, 286, 442, 347),
          'defaults': (1, 1468, 1401, 231, 286, 442, 347),
          'system': (1, 2538, 1397, 212, 256, 442, 339),
          'portable': (0, 2364, 1401, 231, 286, 581, 434)}


def i32(raw, offset):
    return struct.unpack_from('<i', raw, offset)[0]


def frame(node, a, row):
    """Check the original pointers and distinguish trailing nops from zero operands."""
    u = row['unwind']
    v = linked.unwind(node, a)
    fr, ci = (bytes.fromhex(u[k]) for k in ('fde', 'cie'))
    fp, cp = (int(u[k], 16) for k in ('fde_va', 'cie_va'))
    check(i32(fr, 0) + 4 == len(fr) and i32(ci, 0) + 4 == len(ci), 'CIE/FDE length')
    check(fp + 4 - i32(fr, 4) == cp and fp + 8 + i32(fr, 8) == int(row['start'], 16), 'CIE or PC')
    if fr[16]:
        check(fr[16] == 4 and fp + 17 + i32(fr, 17) == int(u['lsda_va'], 16), 'LSDA pointer')
        check(cp + 19 + i32(ci, 19) == int(u['personality_slot'], 16) and
              v['personality'] == '0x5cad7b0', 'personality slot')
    else:
        check(u['lsda_va'] is None and 'personality' not in u, 'unexpected handler')
    check(source.pcs(node, a) == row['sites'], 'LSDA call sites')
    x, y = linked.normalize_unwind(u), linked.normalize_unwind(v)
    check(x[0] == y[0] and x[2] == y[2], 'CIE or LSDA content')
    delta = len(x[1]) - len(y[1])
    check(delta == {ARC: 4, SLOW: -4}.get(a, 0), 'unexpected FDE size delta')
    if delta:
        # The two initial lengths differ. The eight bytes of placement are already omitted.
        left, right = (bytes.fromhex(t['fde'])[16:] for t in (u, v))
        first, second = program_end(left), program_end(right)
        check(first == second and not any(left[first:]) and not any(right[second:]), 'non-padding delta')
        check(x[1][4:9] == y[1][4:9] and left[1+left[0]:first] == right[1+right[0]:second],
              'CFI or extent differs')
    else:
        check(x[1] == y[1], 'CFI or extent differs')
    return delta


def role(node, refs, info, f):
    """Check every saved link destination by its role, independently of placement."""
    d, link = int(f['destination'], 16), int(f['compiled'], 16)
    if d in refs:
        check(link == refs[d], 'incorrect linked instance')
    if d in PARK_SLOTS or d == TIMESPEC:
        if d == TIMESPEC:
            symbol = '8Timespec3now'
            check(info['code'] == hex(link), 'time helper address')
        else:
            ptr, symbol = PARK_SLOTS[d]
            check(relative(node, d) == ptr, 'unlock helper slot')
        check(any(symbol in name for name in info['symbols']), 'unlock symbol')
        return symbol
    if d in PARK_LOC:
        x = info['location']
        check(f['observed'] == location(node, d) and x['file'] != f['observed']['file'], 'vendor path')
        for loc in (x, f['observed']):
            check(loc['file'].endswith('/src/parking_lot.rs') and
                  (loc['line'], loc['column']) == PARK_LOC[d], 'vendor coordinate')
        return 'vendor path'
    if d in placement.ROLES or d in placement.DIRECT or d in TREE or d in SLOW_MUTEX or d == GUARD:
        addr = int(info['code'], 16)
        if d in placement.ROLES:
            target, symbol = placement.ROLES[d]
            check(target not in refs or refs[target] == addr, 'slot for wrong method')
        elif d in SLOW_MUTEX or d in TREE:
            if d in TREE:
                target = d
                symbol = 'BTreeMap'
                method = TREE[d]
                check(addr == link, 'map operation')
            else:
                target, method = SLOW_MUTEX[d]
                symbol = 'parking_lot9raw_mutex'
                check(relative(node, d) == target, 'mutex slot')
            check(any(symbol in name and method in name for name in info['symbols']), 'helper symbol')
            if target == UNLOCK:
                check(addr == refs[UNLOCK], 'guard unlock target')
            check(f['function'] == info['code'] and f['expected'] == extent(node, target), 'helper address')
            check(f['size'] == {0x153a130: 2734, 0x153aa70: 956, 0x5bb59d0: 1709, 0x5bb5650: 885}[target],
                  'helper size')
            return method.lstrip('1234567890')
        else:
            check(addr == link, 'direct target')
            symbol = 'MutexGuard' if d == GUARD else placement.DIRECT[d]
        check(any(symbol in name for name in info['symbols']), 'symbol')
        return 'guard release' if d == GUARD else symbol
    if d in placement.IMPORTS:
        check(info['dynamic'] == list(node.dynamic[d]), 'external symbol')
        return placement.IMPORTS[d]
    if d in LOCAL:
        loc = info['location']
        check(loc['file'] == LOCAL[d] or loc['file'].endswith('/' + LOCAL[d]), 'source path')
        check((loc['line'], loc['column']) == COORDS[d] and f['local'] == dict(loc, file=LOCAL[d])
              and f['observed'] == location(node, d) and f['local'] != f['observed'], 'source coordinates')
        return 'source coordinate'
    if d in placement.LOCATIONS or d == TIME_LOC:
        check(location(node, d) == info['location'], 'shared location')
        return 'Location'
    if d in LITERALS or d in placement.DATA:
        data = (placement.DATA | LITERALS)[d]
        check(info['bytes'] == data.hex() == node.read(d, len(data)).hex(), 'literal bytes')
        if d in LITERALS:
            check(f['data'] == info['bytes'], 'registration data')
            return 'literal'
        return 'data'
    if d == placement.TABLE:
        targets = [link + i - refs[ONCE] for i in struct.unpack('<iiii', bytes.fromhex(info['table']))]
        check(targets == placement.cases(node, d, ONCE), 'jump table')
        return 'Once jump table'
    if d == placement.RESUME:
        check(link == int(info['plt'], 16), 'resume PLT')
        return '_Unwind_Resume'
    check(d in refs and not info, 'unclassified data')
    return {NAMES: 'mutex', NAMES+8: 'tree', VTABLE: 'vtable'}.get(d, 'cell')


def validate(node, plan, doc, verbose=False):
    refs = {int(k, 16): int(v, 16) for k, v in doc['instances'].items()}
    check(doc['target'] == TARGET and set(doc['profiles']) == set(MATRIX), 'wrong input')
    for name, profile in doc['profiles'].items():
        sizes = profile['symbols']
        check((profile['guards'], *(sizes[hex(a)]['size'] for a in (INIT, CTOR, ARC, SLOW, STRICT, DROP)))
              == MATRIX[name], 'compiler control ' + name)
        check(sizes[hex(ONCE)]['size'] == 540 and sizes[hex(GETTER)]['size'] == 107, 'accessor')
        if verbose:
            print('ELF', name, profile['sha256'], 'guard count and extents', MATRIX[name])
    check(set(doc['rows']) == set(doc['fields']) == set(map(hex, plan)), 'body list')
    check(set(refs) == set(plan) | {BASE, BASE+8, BASE+16, STATE, VTABLE, NAMES, NAMES+8} and
          len(set(refs.values())) == len(refs), 'instance set')
    check(all(refs[BASE+i] == refs[BASE]+i for i in (8, 16, 24)) and refs[NAMES+8] == refs[NAMES]+8,
          'split storage')
    check(doc['tables'] == dict(header=struct.pack('<QQQ', 0, 8, 8).hex(), initializer=hex(refs[INIT]),
                                ready='03000000', methods={'24': hex(refs[SHIM]), '32': hex(refs[MUT])}),
          'initializer or method binding')
    check(len(set(doc['token_glue'])) == 3 and
          {hex(refs[GLUE1]), hex(refs[GLUE2])} <= set(doc['token_glue']), 'token destructor selection')
    check(not doc['distinct'], 'inconsistent destination')
    functions = doc['profiles']['selected']['symbols']
    counts = Counter()
    destinations = {}
    personality = set()
    for a, pins in plan.items():
        key = hex(a)
        r = doc['rows'][key]
        raw = bytes.fromhex(r['raw'])
        addr = refs[a]
        size = extent(node, a)
        check(addr == int(r['start'], 16) and len(raw) == r['size'] == size, 'record extent')
        if key in functions:
            check(functions[key] == dict(address=hex(addr), size=size, sha256=digest(raw)), 'symbol body')
        # Only the archived field list from --emit-relocs may be replaced.
        placed = placement.placed(r, a, pins)
        fixed = source.masked(raw, r['fields'])
        target = node.read(a, size)
        check(fixed == source.masked(target, r['fields']) and digest(fixed) == r['masked'], 'fixed code')
        check(placed == target and placement.offsets(a, target, r['fields']) == pins, 'supplied placement')
        linked_fields = placement.offsets(addr, raw, r['fields'])
        for (off, kind, dest), (i, k, v), f in zip(pins, linked_fields, doc['fields'][key], strict=True):
            check((off, kind) == (i, k) == (f['offset'], f['kind']) and
                  (hex(dest), hex(v)) == (f['destination'], f['compiled']), 'field placement')
            check(destinations.setdefault(hex(dest), v) == v, 'two different link addresses')
            check(role(node, refs, doc['details'][hex(dest)], f) == f['role'], 'operand role')
            counts[k] += 1
            counts[f['role']] += 1
        delta = frame(node, a, r)
        if 'personality' in r['unwind']:
            personality.add((r['unwind']['personality_slot'], r['unwind']['personality']))
        equal = sum(x == y for x, y in zip(raw, target, strict=True))
        counts.update(size=size, raw=equal, fields=len(pins), fixed=size-4*len(pins), sites=len(r['sites']),
                      lsda=len(bytes.fromhex(r['unwind']['lsda'])))
        if verbose:
            print('MATCH', key, 'extent', size, 'raw equal', equal, 'fields', len(pins),
                  'fixed equal', size-4*len(pins), 'FDE padding delta', delta, 'sites', len(r['sites']))
    check(set(doc['details']) == set(destinations) and len(destinations) == 84 and len(personality) == 1,
          'destination count or personality')
    check([counts[k] for k in ('size', 'fields', 2, 4, 9, 'fixed', 'sites', 'source coordinate',
                              'mutex', 'tree', 'lock_slow', 'unlock_slow', 'vendor path')]
          == [6965, 228, 97, 33, 98, 6053, 39, 5, 14, 2, 2, 6, 3], 'totals')
    if verbose:
        print('PASS', len(plan), 'functions,', len(destinations), 'destinations',
              {k: counts[k] for k in ('size', 'raw', 'fields', 'fixed', 'sites', 'lsda')})
        print('LIMIT five local coordinates and three vendor paths differ, absolute helper placement supplied')


def controls(node, plan, doc):
    def rejected(label, change):
        altered = copy.deepcopy(doc)
        change(altered)
        try:
            validate(node, plan, altered)
        except ValueError:
            return
        raise ValueError('accepted ' + label)

    def flip(a, item, offset):
        def change(d):
            r = d['rows'][hex(a)]
            if item != 'raw':
                r = r['unwind']
            blob = bytearray.fromhex(r[item])
            blob[offset] ^= 1
            r[item] = blob.hex()
            # Let the displacement controls reach the instruction parser
            # even in records which have their own symbol digest.
            if item == 'raw' and hex(a) in d['profiles']['selected']['symbols']:
                d['profiles']['selected']['symbols'][hex(a)]['sha256'] = digest(blob)
        return change

    def swap(d):
        # The cleanup pair has the same size and body after normalization.
        a, b = hex(GLUE1), hex(GLUE2)
        for key in ('instances', 'rows', 'fields'):
            table = d[key]
            table[a], table[b] = table[b], table[a]

    rejected('fixed', flip(GUARD, 'raw', 0))
    rejected('cleanup instances', swap)
    rejected('padding', flip(ARC, 'fde', -1))
    rejected('CFI', flip(SLOW, 'fde', -8))
    rejected('exception table', flip(ARC, 'lsda', 5))
    rejected('personality', flip(SLOW, 'cie', 19))
    rejected('caller extent', lambda d: d['rows'][hex(ARC)].update(size=232))
    rejected('method', lambda d: d['tables']['methods'].update({'24': d['instances'][hex(MUT)]}))
    rejected('cell', lambda d: d['instances'].update({hex(STATE): d['instances'][hex(BASE)]}))
    rejected('std lock', lambda d: d['profiles']['portable'].update(guards=1))
    rejected('source', lambda d: d['details'][hex(0x63fe408)]['location'].update(line=46))
    rejected('symbol', lambda d: d['details'][hex(0x153a130)].update(symbols=['unknown']))
    rejected('kind', lambda d: d['rows'][hex(GUARD)]['fields'][0].__setitem__(1, 2))
    rejected('wrong slot', lambda d: d['details'][hex(placement.UNREGISTER)].update(code=d['instances'][hex(STRICT)]))
    n = 0
    for a, pins in plan.items():
        for off, _, _ in pins:
            rejected('changed field', flip(a, 'raw', off))
            n += 1
    print('PASS rejected', n, 'field displacements and 14 structural controls')


def receipts(doc):
    """Bind the saved compiler output and Cargo inputs to the Linux transcript."""
    lines = (HERE / 'links.log').read_text(encoding="utf-8").splitlines()
    check(lines[0] == 'rustc 1.95.0 (59807616e 2026-04-14)' and
          'host: x86_64-unknown-linux-gnu' in lines, 'compiler receipt')
    for i in range(9, 18):
        sha, path = lines[i].split('  ', 1)
        local = HERE / Path(path).name if i < 12 else ROOT / path
        check(local.is_relative_to(ROOT) and '..' not in local.parts, 'source path')
        content = local.read_bytes()
        if path == PUBLISH:
            content = original(path, content)
        check(digest(content) == sha, 'source hash ' + local.name)
    for name, profile in doc['profiles'].items():
        i = lines.index('Build ' + name)
        check(lines[i+2] == profile['sha256'] + '  probe' and
              lines[i+4] == digest((HERE / (name + '.log')).read_bytes()) + '  build.log',
              'Cargo transcript ' + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--links', type=Path)
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    check(not args.record or args.links, 'recording requires all four links')
    raw = NODE.read_bytes()
    check(digest(raw) == TARGET, 'wrong node')
    print('TARGET', TARGET)
    node = Image(raw)
    for test in (transition.binding, transition.once, transition.closure, transition.result,
                 release.target_paths, placement.check_target, registration.target_graph):
        test(node)
    plan = anchors()
    saved = HERE / 'records.json'
    if args.links:
        fresh = capture(args.links, node)
        validate(node, plan, fresh, True)
        if args.record:
            receipts(fresh)
            saved.write_text(json.dumps(fresh, sort_keys=True, indent=2) + '\n', encoding="utf-8")
    doc = read(saved)
    receipts(doc)
    validate(node, plan, doc, not args.links)
    if args.links:
        print('PASS fresh and archived matches, records identical including placement', fresh == doc)
    if args.self_test:
        controls(node, plan, doc)


if __name__ == '__main__':
    main()
