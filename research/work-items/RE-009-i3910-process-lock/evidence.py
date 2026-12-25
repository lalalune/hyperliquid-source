"""Independent node #115 registration and database owner link. No probe execution."""
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
W = HERE.parent
ROOT = W.parents[1]
sys.path[:0] = [str(W / ('RE-009-i3910-arguments-' + k)) for k in ('link', 'force', 'proof')]
from elf_records import Image, check, location, only
from machine import BASE, STATE, VTABLE, SLOT, ONCE, MUT, SHIM, INIT, TARGET, code, extent, relative, rip, target
from registration import ARC, CTOR, DROP, GLUE1, GLUE2, SLOW, STRICT, KEY
from source import GETTER, POISON
import linked
import placement
import registration
import source

GUARD, NAMES = 0x1569a40, 0x64ffe60
UNLOCK = 0x5bb5650
PARKING = W / 'RE-002-node115-parking-lot-link/linked-comparison.json'
UID = W / 'RE-001-node115-foundation-registration/records.json'
NODE = ROOT / 'artifacts/node/115/hl-node'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def anchors():
    result = placement.anchors(W)
    for row in read(UID)['records']:
        check(row['start'] not in result, 'duplicate registration')
        result[row['start']] = [(f['offset'], f['kind'], f['destination']) for f in row['bindings']]
    parking = read(PARKING)
    check(parking['target_sha256'] == TARGET, 'parking_lot target')
    row = only(r for r in parking['records'] if r['start'] == UNLOCK)
    build = only(row['builds'])
    check(build['symbol'].endswith('RawMutex11unlock_slow') and row['length'] == 885, 'slow unlock')
    result[UNLOCK] = [(off, kind, dest) for off, kind, _, dest, _ in build['fields']]
    return result


def describe(img):
    """Keep distinct definitions for all local aliases, including three token destructors."""
    symbols = defaultdict(set)
    defs = {}
    for s in img.sections['.symtab'].iter_symbols():
        if s['st_size']:
            a, n = s['st_value'], s['st_size']
            symbols[a].add(s.name)
            defs[a] = n

    def unique(*parts, size=None):
        return only(a for a, names in symbols.items()
                    if (size is None or defs[a] == size) and
                    any(all(t in name for t in parts) for name in names))

    func = {INIT: unique('build_mode8from_env'), GETTER: unique('build_mode16cached_arguments'),
            CTOR: unique('OwnedDbDir3new'), ARC: unique('ArcInner', 'OwnedDbDir', 'drop_in_place'),
            SLOW: unique('Arc$LT$T$C$A$GT$9drop_slow'),
            STRICT: unique('registration12Registration6strict'),
            DROP: unique('registration..Registration$u20$as', '4drop'),
            ONCE: unique('futex', 'Once4call')}
    for a in func.values():
        check(extent(img, a) == defs[a], 'symbol/FDE extent')
    return symbols, defs, unique, func


def selected(img):
    symbols, defs, unique, fn = describe(img)
    base = unique('build_mode9ARGUMENTS', size=32)
    names = unique('registration5NAMES', size=32)
    check(not any('owned_db_home8registry' in n or 'BUILD_MODE' in n for ns in symbols.values() for n in ns),
          'standalone registry or Once')
    check(relative(img, base) == fn[INIT] and img.read(base + 24, 4) == b'\3\0\0\0', 'initializer')
    entries = dict(expose=(fn[GETTER], defs[fn[GETTER]]),
                   force_only=(unique('OwnedDbDir21initialize_build_mode'), 79))
    getter, owner = [source.accessor(img, entries, role, base, fn[ONCE]) for role in entries]
    table = int(getter['table'], 16)
    check(getter['table'] == owner['table'] and struct.unpack('<QQQ', img.read(table, 24)) == (0, 8, 8),
          'same Once methods')
    fn[SHIM], fn[MUT] = [relative(img, table + off) for off in (24, 32)]
    fn[POISON] = relative(img, rip(code(img, fn[MUT])[fn[MUT] + 72]))
    check(any('panic_poisoned' in n for n in symbols[fn[POISON]]), 'poison')
    force = code(img, *entries['force_only'])
    slot = rip(force[int(owner['call'], 16)])
    loc = only(rip(i) for i in force.values() if i.op_str.startswith('r8,'))
    registration.construction(img, fn[CTOR], fn[STRICT], fn[ARC])
    for src, dst, call, handler, site in ((ARC, GLUE1, 0x91, 0x9c, 0xbb), (SLOW, GLUE2, 0xae, 0xb9, 0xd5)):
        a = fn[src]
        fn[dst] = target(code(img, a)[a + site])
        linked.inline_force(img, a, (base, table), loc, slot, fn[DROP], fn[dst], 12, call, handler, 0x32, site)
    fn[GUARD] = target(code(img, fn[STRICT])[fn[STRICT] + 0xe1])
    check(any('MutexGuard' in n and 'drop_in_place' in n for n in symbols[fn[GUARD]]), 'guard')
    slot, = placement.offsets(fn[GUARD], img.read(fn[GUARD], 19), [[15, 9]])
    fn[UNLOCK] = relative(img, slot[2])
    check(any('RawMutex11unlock_slow' in n for n in symbols[fn[UNLOCK]]), 'slow unlock')
    check(len(set(fn.values())) == 15 and set(fn) == set(anchors()), 'one instance per target')
    refs = {**fn, BASE: base, BASE+8: base+8, BASE+16: base+16, STATE: base+24, VTABLE: table,
            NAMES: names, NAMES+8: names+8}
    rows = linked.rows(img, fn, source.fields(img))
    return symbols, defs, refs, rows


# The original line numbers are observed inputs. No path remapping or extra
# lines are used to align these five sites in the comparison crate.
LOCAL = {0x63fe390: 'node115-base/src/build_mode.rs',
         0x63fe3a8: 'node115-base/src/build_mode.rs',
         0x63fe408: 'node115-base/src/registration/token.rs',
         0x63fe438: 'node115-base/src/registration/token.rs',
         0x6408bd0: 'node115-db/src/owned_db_home/directory.rs'}
LITERALS = {0x43777f: b'\x1bSingleton already created: \xc0\0',
            0x44f190: b'\x19Singleton never created: \xc0\0', 0x440f12: KEY}
PARK_LOC = {0x64bd4f0: (352, 45), 0x64bd508: (352, 5), 0x64bd520: (363, 23)}
TIME_LOC = 0x64c4090
LITERALS[0x94a2c1] = b'overflow when adding duration to instant'
PARK_SLOTS = {
    0x64ec148: (0x64fff28, 'parking_lot9HASHTABLE'),
    0x64ec158: (0x5bb6400, 'parking_lot16create_hashtable'),
    0x64ec150: (0x5bb66b0, 'word_lock8WordLock11unlock_slow'),
    0x64ec160: (0x5bb6790, 'word_lock8WordLock9lock_slow'),
    0x64df770: (0x1680bd0, 'option13expect_failed'),
    0x64df848: (0x1681e40, 'panic_const_sub_overflow'),
    0x64df620: (0x1680cbf, 'panic_bounds_check'),
    0x64e0820: (0x1681e20, 'panic_const_shr_overflow')}
TIMESPEC = 0x5c842e0
TREE = {0x153a130: '6insert', 0x153aa70: '6remove'}
SLOW_MUTEX = {0x64e01f8: (0x5bb59d0, '9lock_slow'), 0x64e0f38: (0x5bb5650, '11unlock_slow')}


def relation(img, target_img, symbols, defs, refs, dest, actual):
    if dest in PARK_SLOTS or dest == TIMESPEC:
        if dest == TIMESPEC:
            name, ptr = '8Timespec3now', actual
        else:
            target_addr, name = PARK_SLOTS[dest]
            check(relative(target_img, dest) == target_addr, 'slow unlock slot')
            ptr = relative(img, actual)
        check(any(name in n for n in symbols[ptr]), 'slow unlock symbol')
        return dict(role=name)
    if dest in PARK_LOC or dest == TIME_LOC:
        local, other = location(img, actual), location(target_img, dest)
        if dest == TIME_LOC:
            check(local == other, 'stdlib time location')
            return dict(role='Location')
        for x in (local, other):
            check(x['file'].endswith('/src/parking_lot.rs') and
                  (x['line'], x['column']) == PARK_LOC[dest], 'parking_lot_core coordinate')
        return dict(role='vendor path', observed=other)
    if dest in LOCAL:
        loc = location(img, actual)
        check(loc['file'].endswith('/' + LOCAL[dest]) or loc['file'] == LOCAL[dest], 'source file')
        loc['file'] = LOCAL[dest]
        other = location(target_img, dest)
        check(loc != other, 'expected distinct local Location')
        return dict(role='source coordinate', observed=other, local=loc)
    if dest in LITERALS:
        text = LITERALS[dest]
        check(img.read(actual, len(text)) == target_img.read(dest, len(text)) == text, 'literal')
        return dict(role='literal', data=text.hex())
    if dest in (NAMES, NAMES + 8, GUARD):
        check(refs[dest] == actual, 'wrong registry or guard')
        return dict(role={NAMES: 'mutex', NAMES+8: 'tree', GUARD: 'guard release'}[dest])
    if dest in TREE or dest in SLOW_MUTEX:
        if dest in TREE:
            path, token, method, fn = 'BTreeMap', TREE[dest], dest, actual
        else:
            path = 'parking_lot9raw_mutex'
            method, token = SLOW_MUTEX[dest]
            check(relative(target_img, dest) == method, 'target mutex helper')
            fn = relative(img, actual)
        check(any(path in s and token in s for s in symbols[fn]), 'map or mutex symbol')
        check(defs[fn] == extent(img, fn), 'helper symbol and FDE')
        return dict(role=token[1:] if token[:2] != '11' else token[2:],
                    function=hex(fn), size=defs[fn], expected=extent(target_img, method))
    role = placement.resolve(img, symbols, refs, dest, actual, target_img, refs[ONCE])
    return dict(role=role)


def bindings(img, node, symbols, defs, refs, rows):
    plan = anchors()
    result = {}
    seen = {}
    for key, row in rows.items():
        a = int(key, 16)
        base = int(row['start'], 16)
        fields = placement.offsets(base, bytes.fromhex(row['raw']), row['fields'])
        out = []
        for (off, kind, dest), (i, k, addr) in zip(plan[a], fields, strict=True):
            check((i, k) == (off, kind), 'relocation offset or kind')
            proof = relation(img, node, symbols, defs, refs, dest, addr)
            out.append(dict(offset=i, kind=k, destination=hex(dest), compiled=hex(addr), **proof))
            seen.setdefault(dest, set()).add(addr)
        result[key] = out
    return result, {hex(d): sorted(map(hex, links)) for d, links in seen.items() if len(links) > 1}


def measure(raw):
    img = Image(raw)
    symbols, defs, unique, functions = describe(img)
    guard = {v for v, names in symbols.items()
             if any('MutexGuard' in n and 'parking_lot' in n and 'drop_in_place' in n for n in names)}
    return {'sha256': digest(raw), 'length': len(raw), 'guards': len(guard),
            'symbols': {hex(k): dict(address=hex(v), size=defs[v],
                                     sha256=digest(img.read(v, defs[v]))) for k, v in functions.items()}}


def capture(directory, node):
    profiles = {v: measure((directory / v / 'probe').read_bytes())
                for v in ('selected', 'defaults', 'system', 'portable')}
    img = Image((directory / 'selected/probe').read_bytes())
    symbols, defs, refs, rows = selected(img)
    for row in rows.values():
        if 'personality' in row['unwind']:
            check(any('rust_eh_personality' in s for s in symbols[int(row['unwind']['personality'], 16)]),
                  'personality')
    fields, repeated = bindings(img, node, symbols, defs, refs, rows)
    copies = sorted(a for a, values in symbols.items() if any(
        'drop_in_place' in s and 'node115_base..registration..Registration$GT$' in s for s in values))
    check(len(copies) == 3 and all(refs[k] in copies for k in (GLUE1, GLUE2)), 'token copies')
    addresses = {f['destination']: f['compiled'] for fs in fields.values() for f in fs}
    check(not repeated, 'inconsistent destination')
    return dict(target=TARGET, tables=tables(img, refs), details=details(img, symbols, addresses),
                profiles=profiles, rows=rows, fields=fields, distinct=repeated,
                instances={hex(k): hex(v) for k, v in refs.items()}, token_glue=list(map(hex, copies)))


def tables(img, refs):
    """Archive the actual indirect loader outputs so stored replays can check them too."""
    methods = {str(off): hex(relative(img, refs[VTABLE] + off)) for off in (24, 32)}
    return dict(methods=methods, header=img.read(refs[VTABLE], 24).hex(),
                initializer=hex(relative(img, refs[BASE])), ready=img.read(refs[STATE], 4).hex())


def details(img, symbols, addresses):
    result = {}
    for k, v in sorted(addresses.items()):
        dest = int(k, 16)
        actual = int(v, 16)
        data = {}
        if dest in PARK_SLOTS or dest == TIMESPEC:
            ptr = actual if dest == TIMESPEC else relative(img, actual)
            data.update(code=hex(ptr), symbols=sorted(symbols[ptr]))
        elif dest in placement.ROLES or dest in SLOW_MUTEX or dest in placement.DIRECT or dest in (*TREE, GUARD):
            if dest in placement.ROLES or dest in SLOW_MUTEX:
                actual = relative(img, actual)
            data.update(code=hex(actual), symbols=sorted(symbols[actual]))
        elif dest in placement.IMPORTS:
            data['dynamic'] = list(img.dynamic[actual])
        elif dest in placement.DATA or dest in LITERALS:
            data['bytes'] = img.read(actual, len((placement.DATA | LITERALS)[dest])).hex()
        elif dest in placement.LOCATIONS or dest in LOCAL or dest in PARK_LOC or dest == TIME_LOC:
            data['location'] = location(img, actual)
        elif dest == placement.TABLE:
            data['table'] = img.read(actual, 16).hex()
        elif dest == placement.RESUME:
            data['plt'] = hex(img.plt_slot('_Unwind_Resume')[0])
        result[k] = data
    return result
