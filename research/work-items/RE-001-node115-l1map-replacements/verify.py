"""RE-001 #3906. Bind the two #115 L1Map replacements to a caller and their children."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize
from foundation_lsda_call_site import walk_eh_frame

EXPECTED_OFFLINE_LOG_SHA256 = '8530561aa78288d7d4a2632f81f22b1d826236f6f81da5045ca713c626bceb2b'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
    raise AssertionError('offline.log exact mismatch')


WORK = HERE.parent
FRAMES = runpy.run_path(str(WORK / 'RE-001-node115-debug-formatter-bindings/verify.py'))
CALLER = 0x55e3770
ROOTS = {'signed': 0x4dbe6b0, 'unsigned': 0x4dbe7e0}
CHILDREN = {'signed': (0x4dcdbd0, 0x51f4880, 0x57eb220),
            'unsigned': (0x4dc0cd0, 0x51f10b0, 0x57e9f40)}
EXPECT = 0x1680bd0
MESSAGE = b'Out of bounds access'
MAP_FILE = 'base/src/l1_map/entry.rs'
OWNER = 'l1/src/exchange/simulate_portfolio_margin.rs'
read = FRAMES['read']


def relative(code, base, offset):
    return base + offset + 4 + struct.unpack_from('<i', code, offset)[0]


def location(im, addr, path, line, column):
    ptr = im.relative()[addr]
    n, ln, col = struct.unpack('<QII', read(im, addr + 8, 16))
    require((n, ln, col) == (len(path), line, column) and read(im, ptr, n) == path.encode(),
            f'location at {addr:#x}')
    return dict(address=addr, pointer=ptr, path=path, line=ln, column=col)


def caller(im, code):
    """Probe instructions at the boundaries from the complete caller disassembly."""
    require(im.exact_fde(CALLER) == (CALLER, 0x55e4ad0) and len(code) == 4960, 'caller extent')
    edges = []

    def check(a, pattern):
        off = a - CALLER
        expected = bytes.fromhex(pattern)
        require(code[off:off+len(expected)] == expected, f'caller instruction {a:#x}')
        return off + len(expected)

    def edge(a, pattern, dest, site=None):
        field = check(a, pattern)
        require(relative(code, CALLER, field) == dest, f'caller destination {a:#x}')
        item = dict(instruction=a, destination=dest)
        if site:
            item['location'] = location(im, dest, OWNER, *site)
        edges.append(item)

    # The addends in rbp and r15 feed rdx. Both adds check OF.
    check(0x55e38a7, '4801eb 7033')
    check(0x55e38be, '488dbc24e0020000 488b742418 4889ea')
    check(0x55e3c05, '4c01fb 7046')
    check(0x55e3c0e, '488dbc24e0020000 488bb424d0020000 4c89fa')
    for a in (0x55e38ce, 0x55e3c21):
        edge(a, '488d0d', 0x64aa5c0, (66, 33))
        edge(a + 7, 'e8', ROOTS['signed'])

    # Two paths subtract rax after a borrow. Other predecessors can
    # reach the same call without that subtraction or with a different map.
    for a in (0x55e46bc, 0x55e474f):
        check(a, '4829e9')
        edge(a + 3, '0f82', 0x55e41fe)
    check(0x55e41fe, '4829c5')
    for a in (0x55e43a4, 0x55e456f):
        edge(a, '0f84', 0x55e4210)
    check(0x55e4210, '488dbc2448020000')
    edge(0x55e4218, '488d0d', 0x64aa620, (130, 48))
    check(0x55e46f0, '4889c5 488dbc2480000000')
    edge(0x55e46fb, '488d0d', 0x64aa608, (127, 53))
    edge(0x55e4702, 'e9', 0x55e421f)
    check(0x55e421f, '4c89ee 4889ea')
    edge(0x55e4225, 'e8', ROOTS['unsigned'])

    check(0x55e42cc, '4889c5 488dbc2480000000 488d742470')
    edge(0x55e42dc, 'e8', 0x4ddd300)
    check(0x55e42e1, '4989d7 a801 b800000000 4c0f44f8')
    # MUL by 100, then a lookup and two SUB/CMOVB pairs. A borrow in
    # the first subtraction selects the other map and its location.
    check(0x55e475d, '488d9c2480000000')
    edge(0x55e4765, '488d2d', 0x64aa5f0, (113, 30))
    edge(0x55e476c, '4c8d35', 0x64aa5d8, (110, 49))
    check(0x55e4805, 'b864000000 48f722')
    edge(0x55e480d, '0f80', 0x55e4780)
    check(0x55e4813, '4989c5 4889df 488d742470')
    edge(0x55e481e, 'e8', 0x4ddd300)
    check(0x55e4823, 'a801 b800000000 480f44d0')
    check(0x55e482e, '4889d0 4c29e8 4889df 488d8c2448020000 480f42f9 4c89f1 '
                     '480f42cd 4929d5 4c0f42e8 4c89e6 4c89ea')
    edge(0x55e4857, 'e8', ROOTS['unsigned'])
    return dict(address=CALLER, size=len(code), sha256=digest(code), edges=edges)


def compiler(mode, data):
    build = WORK / 'RE-001-node115-foundation-map-call-bindings/verify.py'
    obj = runpy.run_path(str(build))['Build'](data)
    symbol, = [k for k in obj.functions if k.startswith('_ZN5probe7replace17h')]
    insert, = [k for k in obj.functions if 'L1Map' in k and '6insert17h' in k]
    other = obj.functions[insert][0]
    section = '.text.' + symbol
    code, fields = obj.functions[symbol]
    require(len(code) == 289 and len(other) == 254, 'replace vs ordinary insert')
    require(code == obj.data[section], 'whole section')
    operands = []
    for p, kind, add, (name, sec, val) in obj.operands(section):
        require(add == -4 and not val and code[p:p+4] == bytes(4), 'unplaced compiler field')
        row = dict(offset=p, kind=kind, addend=add, symbol=name)
        if kind == 4:
            func = sec.removeprefix('.text.')
            helper, _ = obj.functions[func]
            require(helper == obj.data[sec], 'helper extent')
            row.update(size=len(helper), sha256=digest(helper))
        elif kind == 2 and sec.startswith('.data.rel.ro.'):
            # The source path may share a string pool with a nonzero addend.
            (off, k, delta, (_, pool, start)), = obj.operands(sec)
            require((off, k) == (0, 1), 'compiler path field')
            length, line, column = struct.unpack_from('<QII', obj.data[sec], 8)
            idx = start + delta
            path = obj.data[pool][idx:idx+length].decode()
            row.update(path=path, line=line, column=column)
        elif kind == 2:
            require(obj.data[sec] == MESSAGE, 'compiler bounds message')
            row.update(literal=MESSAGE.decode())
        else:
            require(kind == 9 and '6option13expect_failed' in name, 'compiler panic')
        operands.append(row)
    require(fields == [{k: r[k] for k in ('offset', 'kind', 'addend')} for r in operands],
            'compiler mask disagreement')
    return dict(mode=mode, symbol=symbol, size=len(code), source_body_sha256=digest(code),
                relocations=operands, frame=FRAMES['extract_frame'](obj, section),
                ordinary_insert=dict(symbol=insert, size=len(other), sha256=digest(other))), code


def compare_unplaced(a, code, target, fields):
    require(all(f.get('width', 4) == 4 and f['addend'] == -4
                and code[f['offset']:f['offset']+4] == bytes(4) for f in fields),
            'nonzero or unexpected compiler field')
    result = compare(code, target, fields)
    require(result['relocation_qualified'] and result['raw_equal'] == (not fields), f'code mismatch {a:#x}')
    return result


def replacement(im, mode, template, code, target):
    a = ROOTS[mode]
    n = len(code)
    require(im.exact_fde(a) == (a, a+289) and template['size'] == n == 289, 'replacement extent')
    require(template['mode'] == mode and digest(code) == template['source_body_sha256'],
            'replacement identity')
    fields = template['relocations']
    require([(r['offset'], r['kind']) for r in fields] ==
            [(27, 4), (117, 4), (214, 4), (242, 2), (249, 2), (260, 9),
             (267, 2), (274, 2), (285, 9)], 'replacement relocation map')
    result = compare_unplaced(a, code, target, fields)
    linked = []
    for i, r in enumerate(fields):
        p = r['offset']
        va = relative(target, a, p)
        edge = dict(offset=p, address=va)
        if i < 3:
            require(va == CHILDREN[mode][i], f'wrong {mode} child at +{p}')
            require(('5entry17h', '12insert_entry17h', '10insert_mut17h')[i] in r['symbol'],
                    'wrong compiler child')
            size = im.exact_fde(va)[1] - va
            edge.update(size=size, same_extent=r['size'] == size)
        elif p in (242, 267):
            require(va == 0x9171a2 and read(im, va, len(MESSAGE)) == MESSAGE
                    and r['literal'] == MESSAGE.decode(), 'bounds message')
        elif p in (249, 274):
            line, col = (64, 17) if p == 249 else (60, 13)
            edge.update(location=location(im, va, MAP_FILE, line, col),
                        same_location=(r['path'], r['line'], r['column']) == (MAP_FILE, line, col))
        else:
            require(va == 0x64df770 and im.relative()[va] == EXPECT
                    and '6option13expect_failed' in r['symbol'], 'expect_failed slot')
            edge.update(function=EXPECT)
        linked.append(edge)
    return dict(start=a, end=a+n, **template, target_body_sha256=digest(target),
                comparison=result, operands=linked)


# Each tuple refers to a compiler excerpt and its original relocation list.
# Use the unplaced object records even if the live registry changes later.
ARCHIVES = (
    ('RE-001-node115-foundation-map-lookup', 'rebuilt.hex', 'records.json', 'records', [105, 133, 145, 149]),
    ('RE-001-node115-foundation-map-promotion', 'rebuilt.hex', 'records.json', 'records', [89, 95]),
    ('RE-002-node115-collections-monomorph-census', 'bodies.bin', 'census.json', 'windows',
     [2334, 2455, 2496, 2505, 2622, 3003, 3015, 3291, 3333]),
    ('RE-001-node115-l1map-pairs', 'helpers.bin', 'linked-comparison.json', 'records', [117]),
    ('RE-002-node115-sysroot-residual-census', 'bodies.bin', 'census.json', 'records', [2190, 3005]),
    ('RE-002-node115-rust-vendor-wave7-census', 'bodies.bin', 'census.json', 'records', [188]),
    ('RE-001-node115-wave20-unattributed-b-census', 'bodies.bin', 'windows.json', 'records', [247, 2281]),
    ('RE-002-node115-thinlto-wave4-census', 'bodies.bin', 'census.json', 'records', [1009]),
    ('RE-002-node115-wave20-sysroot-mono-census', 'bodies.bin', 'windows.json', 'records', [946]),
    ('RE-002-node115-std-census', 'bodies.bin', 'census.json', 'records', [82]),
)
# Follow differing destinations for two levels below the three direct calls.
NEXT = {0x4dcdbd0: {202: 0x5b91660, 432: 0x5156680},
        0x4dc0cd0: {202: 0x5b86cf0, 432: 0x5159b70},
        0x51f4880: {73: 0x4c57580}, 0x51f10b0: {73: 0x4c39ea0},
        0x57eb220: {47: 0x57ff2d0}, 0x57e9f40: {47: 0x45615f0},
        0x5156680: {201: 0x4ce4ef0, 344: 0x4f3d190}, 0x5159b70: {201: 0x4cc8d10, 344: 0x36fdd80},
        0x57ff2d0: {13: 0x5962620}, 0x45615f0: {13: 0x43bbbf0}}


def removal(im, data):
    """Two paths in the caller also use this removal operation."""
    a = 0x4ddd300
    require(im.exact_fde(a) == (a, a+613) and len(data) == 613, 'removal extent')
    checks = {
        0x14: '31c0 483b07 0f818e000000 488d7b08',                 # capacity niche
        0x2b: '4c8b6318 48b80000000000000080 483903 0f94c0 '
              '4983fc20 0f92c1 20c1 80f901 0f85a1010000',         # tree and len < 32
        0xec: '4889c8 48c1e004 4c8b740608',                       # value at 16 * index + 8
        0x1d6: '48892b 4c897308 48c7431000000000',                # install zero head
    }
    for p, pattern in checks.items():
        require(data.startswith(bytes.fromhex(pattern), p), f'removal instruction +{p}')
    edges = []
    for p, dest in ((0x23, 0x51d6730), (0xb0, 0x57f47c0), (0x146, 0x5b86cf0),
                    (0x1c6, 0x51db960), (0x22c, 0x580cf10), (0x260, 0x63f0a50)):
        require(data[p] == 0xe8 and relative(data, a, p + 1) == dest, f'removal call +{p}')
        edges.append(dict(instruction=a+p, destination=dest))
    bucket = WORK / 'RE-001-node115-foundation-bucket-timestamp/verify.py'
    require(runpy.run_path(str(bucket))['plt_import'](im, 0x63f0a50) == '_Unwind_Resume',
            'removal cleanup')
    return dict(address=a, size=len(data), sha256=digest(data), calls=edges)


def imports(im):
    slots = {}
    for addr, kind, addend, sym in im.relocations():
        if kind == 6 and addend == 0 and addr in (0x64df508, 0x64df568):
            pos = im.named['.dynsym']['address'] + sym * 24
            idx, = struct.unpack('<I', read(im, pos, 4))
            name = read(im, im.named['.dynstr']['address'] + idx, 8)
            slots[addr] = name.split(b'\0')[0].decode()
    require(slots == {0x64df508: 'memcpy', 0x64df568: 'memmove'}, 'memory imports')
    return slots


def destinations(im, slots, a, target, fields):
    edges = {}
    for f in fields:
        p = f['offset']
        kind = f.get('kind', f.get('type'))
        va = relative(target, a, p)
        edge = dict(kind=kind, address=va)
        if kind == 9:
            if va in slots:
                edge['import'] = slots[va]
            else:
                edge['function'] = im.relative()[va]
        else:
            require(kind in (2, 4), 'helper relocation kind')
        if p in NEXT.get(a, {}):
            require(edge.get('function', va) == NEXT[a][p], f'helper binding {a:#x}+{p}')
        edges[str(p)] = edge
    return edges


def search(im):
    archive = WORK / 'RE-002-node115-l1map-ring-search'
    document = json.loads((archive / 'comparisons.json').read_bytes())
    a = 0x57f47c0
    r, = [r for r in document['matches'] if r['start'] == a]
    source = document['source_methods'][0]
    require(document['target_sha256'] == SHA256 and im.exact_fde(a) == (a, r['end'])
            and source['role'] == r['role'] == 'scalar16', 'ring search extent')
    off, n = source['offset'], source['bytes']
    code = (archive / 'bodies.bin').read_bytes()[off:off+n]
    target = read(im, a, r['end'] - a)
    require(digest(code) == source['body_sha256'] == r['body_sha256'] == digest(target)
            and not source['relocations'], 'ring search code')
    return dict(address=a, size=n, archive=archive.name, file='bodies.bin',
                record=['comparisons.json', 'source_methods', 0], offset=off, symbol=source['symbol'],
                source_sha256=digest(code), target_sha256=digest(target),
                comparison=compare_unplaced(a, code, target, []), destinations={})


def helpers(im):
    slots = imports(im)
    result = {0x57f47c0: search(im)}
    for folder, source, doc, key, rows in ARCHIVES:
        archive = WORK / folder
        raw = (archive / source).read_bytes()
        if source.endswith('.hex'):
            raw = bytes.fromhex(raw.decode())
        records = json.loads((archive / doc).read_bytes())[key]
        for i in rows:
            r = records[i]
            a, end = r['start'], r['end']
            require(a not in result and im.exact_fde(a) == (a, end), 'helper extent')
            off = r.get('source_offset', r.get('source_body_offset'))
            code = raw[off:off+end-a]
            target = read(im, a, end-a)
            require(digest(code) == r['source_body_sha256'], f'archived source hash {a:#x}')
            if 'target_body_sha256' in r or 'target_sha256' in r:
                require(digest(target) == r.get('target_body_sha256', r.get('target_sha256')),
                        f'archived target hash {a:#x}')
            fields = r['relocations']
            result[a] = dict(address=a, size=end-a, archive=folder, file=source,
                             record=[doc, key, i], offset=off, symbol=r.get('symbol', r.get('source_symbol')),
                             source_sha256=digest(code), target_sha256=digest(target),
                             comparison=compare_unplaced(a, code, target, fields),
                             destinations=destinations(im, slots, a, target, fields))
    deeper = {k for group in NEXT.values() for k in group.values()}
    require(set(result) == {EXPECT, 0x51d6730, 0x57f47c0, 0x51db960, 0x580cf10}
            | set(NEXT) | deeper, 'helper set')
    pairs = [*zip(*CHILDREN.values(), strict=True), (0x5b91660, 0x5b86cf0),
             (0x5156680, 0x5159b70), (0x4c57580, 0x4c39ea0), (0x57ff2d0, 0x45615f0)]
    for left, right in pairs:
        x, y = result[left], result[right]
        require(x['source_sha256'] == y['source_sha256'], 'paired compiler bytes')
        u, v = x['destinations'], y['destinations']
        require(u.keys() == v.keys() and {int(k) for k in u if u[k] != v[k]} ==
                NEXT.get(left, {}).keys() == NEXT.get(right, {}).keys(), 'distinct child edges')
    return [result[a] for a in sorted(result)]


def evaluate(im, builds):
    records = []
    for mode, a in ROOTS.items():
        template, code = builds[mode]
        records.append(replacement(im, mode, template, code, read(im, a, len(code))))
    x, y = records
    require(x['symbol'] != y['symbol'] and x['source_body_sha256'] == y['source_body_sha256'],
            'different monomorphizations, equal compiler bytes')
    require(all(u['symbol'] != v['symbol'] for u, v in
                zip(x['relocations'][:3], y['relocations'][:3], strict=True)), 'child symbols')
    section = im.named['.eh_frame']
    base = section['address']
    cies, fdes = walk_eh_frame(read(im, base, section['size']), base)
    for r in records:
        frame, = [f for f in fdes if f['entry'] == r['start']]
        r['unwind'] = FRAMES['check_frame']('replace', r['start'], dict(size=r['size'], **r['frame']),
                                             frame, cies[frame['cie_record_offset']], base)
    del cies, fdes
    children = helpers(im)
    return dict(target_sha256=SHA256, caller=caller(im, read(im, CALLER, 4960)),
                removal=removal(im, read(im, 0x4ddd300, 613)), records=records, helpers=children)


def thin_profile(directory, mode):
    """Resolve the helper references across the compiler's post-ThinLTO CGUs."""
    build = WORK / 'RE-001-node115-foundation-map-call-bindings/verify.py'
    object_type = runpy.run_path(str(build))['Build']
    funcs = {}
    for path in sorted((directory / mode).glob('probe.probe.*rcgu.o')):
        obj = object_type(path.read_bytes())
        for name, (code, fields) in obj.functions.items():
            if any(marker in name for marker in ('7replace17h', '5entry17h', '12insert_entry17h',
                                                  '10insert_mut17h', '6remove17h')):
                require(name not in funcs, 'duplicate profile symbol')
                funcs[name] = (obj, code, fields)
    root, = [s for s in funcs if s.startswith('_ZN5probe7replace17h')]
    remove, = [s for s in funcs if 'L1Map' in s and '6remove17h' in s]
    obj, code, _ = funcs[root]
    names = [s.removeprefix('.text.') for _, k, _, (s, _, _) in obj.operands('.text.' + root) if k == 4]
    require(len(names) == 3, 'ThinLTO calls')
    compared = []
    for sym, address in zip([root, *names, remove], [ROOTS[mode], *CHILDREN[mode], 0x4ddd300], strict=True):
        _, code, fields = funcs[sym]
        compared.append(dict(symbol=sym, address=address, size=len(code), sha256=digest(code),
                             relocations=fields))
    return compared


def check_profiles(im, rows, by_address, mode):
    targets = [ROOTS[mode], *CHILDREN[mode], 0x4ddd300]
    require([r['address'] for r in rows] == targets, 'profile addresses')
    result = []
    for r in rows:
        a = r['address']
        size = im.exact_fde(a)[1] - a
        pair = dict(address=a, node_size=size, local_size=r['size'], same_size=size == r['size'])
        if pair['same_size']:
            ref = by_address[a]
            require(ref['source_sha256'] == r['sha256'], 'ThinLTO bytes vs archive')
            require([(int(i), edge['kind']) for i, edge in ref['destinations'].items()] ==
                    [(f['offset'], f['kind']) for f in r['relocations']], 'ThinLTO relocation map')
            pair['raw_equal_bytes'] = ref['comparison']['raw_equal_bytes']
        result.append(pair)
    return result


def check_compiler(fresh, archived):
    """Only the local Rust symbol hashes vary between the two build roots."""
    def local_symbols(report):
        for mode in ROOTS:
            ordinary, thin = report[mode]['ordinary'], report[mode]['thin']
            # replace, entry (the +27 direct call), ordinary insert or ThinLTO remove
            yield from (ordinary, ordinary['relocations'][0], ordinary['ordinary_insert'])
            yield from (thin[0], thin[1], thin[4])

    # Compare the full mangled stem, including any .text. section prefix.
    # The caller has already resolved these symbols against each fresh object.
    candidate = deepcopy(fresh)
    renamed = {}
    for row, ref in zip(local_symbols(candidate), local_symbols(archived), strict=True):
        before = re.fullmatch(r'(.+17h)([0-9a-f]{16})E', ref['symbol'])
        after = re.fullmatch(r'(.+17h)([0-9a-f]{16})E', row['symbol'])
        require(before and after and before[1] == after[1], 'compiler symbol role or hash')
        require(renamed.setdefault(before[2], after[2]) == after[2], 'compiler symbol reference')
        row['symbol'] = ref['symbol']
    require(candidate == archived, 'compiler replay')
    if fresh != archived:
        # Both complete builds renamed all 12 local symbols. Reject partial
        # edits, aliases and reuse of an archived hash in a different role.
        reserved = set(re.findall(r'17h([0-9a-f]{16})E', json.dumps(archived)))
        require(len(renamed) == len(set(renamed.values())) == 12
                and reserved.isdisjoint(renamed.values()), 'compiler symbol mapping')
        print('Checkout-dependent Rust hashes', renamed)


def run(directory=None, save=False):
    require(not save or directory, 'a fresh compiler directory is required to save')
    # Both ordinary builds reproduce the same bytes. Keep just one copy,
    # checked against the independent earlier rebuild and its field map.
    prior = WORK / 'RE-001-node115-foundation-l1map-exchange'
    previous = json.loads((prior / 'records.json').read_bytes())
    require(previous['target_sha256'] == SHA256, 'earlier target')
    code = (prior / 'bodies.bin').read_bytes()
    inputs = HERE / 'compiler.json'
    if directory:
        fresh = {}
        for mode in ROOTS:
            t, local = compiler(mode, (directory / (mode + '.o')).read_bytes())
            require(code == local, 'independent compiler body')
            fresh[mode] = dict(ordinary=t, thin=thin_profile(directory, mode))
        if save:
            inputs.write_text(json.dumps(fresh, indent=2) + '\n')
        check_compiler(fresh, json.loads(inputs.read_bytes()))
    data = json.loads(inputs.read_bytes())
    builds = {}
    for mode, row in zip(ROOTS, previous['records'], strict=True):
        t = data[mode]['ordinary']
        require(row['start'] == ROOTS[mode] and row['source_body_sha256'] == digest(code)
                and row['relocations'] == [dict(offset=r['offset'], kind=r['kind'], width=4,
                                                addend=r['addend']) for r in t['relocations']],
                'previous mask or range')
        builds[mode] = t, code
    im = load_image()
    result = evaluate(im, builds)
    refs = {r['address']: r for r in result['helpers']}
    result['thin'] = {mode: check_profiles(im, data[mode]['thin'], refs, mode) for mode in ROOTS}
    path = HERE / 'bindings.json'
    if save:
        path.write_text(json.dumps(result, indent=2) + '\n')
    require(result == json.loads(path.read_bytes()), 'target replay')
    print('Node 115', SHA256)
    for r in result['records']:
        print(r['mode'], hex(r['start']), r['symbol'], 'raw', r['comparison']['raw_equal_bytes'],
              'FDE record bytes', len(r['unwind']['target_fde']) // 2)
        print('Direct child lengths (local, node)',
              [(x['size'], y['size']) for x, y in zip(r['relocations'][:3], r['operands'][:3])])
        print('ThinLTO replace, entry, tree insert, ring insert, remove (local, node)',
              [(x['local_size'], x['node_size']) for x in result['thin'][r['mode']]])
    print('Replacements', summarize([r['comparison'] for r in result['records']]))
    print('Unplaced helper comparisons', summarize([r['comparison'] for r in result['helpers']]))
    print('Archived compiler inputs and target replay agree.')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    run(args.build, args.save)
