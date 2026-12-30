"""Static RE-009 #3910 replay of the scanner and restore links against #115."""
import argparse
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
REFERENCE = WORK/'RE-009-i3910-storage-reference-check'
BASELINE_DIR = REFERENCE.parent / 'RE-009-i3910-storage-integration/baseline'
sys.path.insert(0, str(REFERENCE.resolve()))
import verify  # noqa: E402
from verify import refs  # noqa: E402

uc, require = refs.uc, refs.require
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = '5a8dd2bcae9754ab69a95107be844da4539a318b'
ROOTS = {0x25d3f20: ('scan', 0, 3467), 0x44681e0: ('restore', 1228, 2434),
         0x4468e30: ('scan', 5253, 2960), 0x59ffa30: ('scan', 8213, 3467)}
PRIOR = {'scan': ('home', '47285305370b491bd26c9e89a38a4e8c57b2c7665fd0ce62a1b98bdde340a092'),
         'restore': ('restore', '0b2a75979b7a1ba18e7e3563397ff02e28099f1834ddd9e0cb955d60491a69ab')}
LIVE = 0x64f01c0
RESULT = HERE/'records.json'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def mask(data, offsets, width=4):
    return refs.raw_equal.closure.masked(data, [(o, width) for o in offsets])


def field_target(pc, blob, offset, delta=0):
    return pc + offset + 4 + struct.unpack_from('<i', blob, offset)[0] - delta


def state(target, address):
    data = target.read(address, 32)
    require(target.section(address) == '.data', 'cell storage')
    require(data == bytes(24) + struct.pack('<Q', 3), 'initial cell bytes')
    require([i for i in range(32) if address+i in target.node.pointer] == [0], 'one initializer')
    init = target.node.pointer[address]
    return {'address': hex(address), 'sha256': sha(data), 'init': hex(init),
            'init_size': target.elf.fdes[init]['end'] - init}


def frame(image, addr):
    f = image.elf.frame(addr)
    return {'cfa': sha(f['cfa']), 'cie': sha(f['cie']), 'personality': f['personality'],
            'lsda': sha(f['lsda']), 'types': list(f['types']), 'sites': len(f['sites'])}


def baseline():
    checks = {'refs.py': '2d7c70993f0045805ba31866d258618438f5004a213172433ae9e03b2006d1c1',
              'verify.py': '3f7bc06d241b05aacefb0b24b4294b2104e4fd35ac65ee9cb5c02f152129401a',
              'records.json': '90a4b20ea87220510c25e02d5b68985dbca5bd79a864c5224c66967359447342',
              'differences.tsv': '5ff215fab755a7788b1933e68a9d3f70a34a94004a37248257cf1814255633f5'}
    for name, digest in checks.items():
        require(sha(((BASELINE_DIR if name in ('records.json', 'differences.tsv') else REFERENCE) / name).read_bytes()) == digest, f'reference changed: {name}')
    old = {int(r['start'], 16): r for r in json.loads((BASELINE_DIR / 'records.json').read_bytes()) if int(r['start'], 16) in ROOTS}
    table = {tuple(int(v, 16) for v in line.split('\t')[:2]): line.split('\t')[2]
             for line in verify.TABLE.read_text(encoding="utf-8").splitlines()[1:] if int(line.split('\t')[0], 16) in ROOTS}
    require(table == {(a, f['offset']): f['class'] for a, r in old.items() for f in r['fields']
                      if f['class'] not in (*refs.SAME, 'cell')}, 'reference differences')
    placed = {}
    for name, (family, expected) in PRIOR.items():
        blob = (WORK/f'RE-009-i3910-{family}-placement/placed.bin').read_bytes()
        require(sha(blob) == expected, 'prior placement changed')
        for a, (which, pos, size) in ROOTS.items():
            if which == name:
                placed[a] = blob[pos:pos+size]
    return old, placed


class Link(refs.Target):
    """Interpret a new PIE's symbols, R_RELATIVE, GLOB_DAT and PLT using the same ELF reader."""
    def __init__(self, path):
        self.elf = uc.Image(path.read_bytes())
        self.node = refs.placer.Node(self.elf, [])
        self.imports = {slot: name for name, slots in self.node.imports.items() for slot in slots}
        self.plt = {va: name for name, va in self.node.plt.items()}

    def caller(self, record):
        addresses = {va for name, va in self.elf.symbols.items()
                     if refs.plain(name) == record['symbol'] and va in self.elf.fdes
                     and self.elf.fdes[va]['end']-va == record['bytes']}
        require(len(addresses) == 1, 'ambiguous linked caller')
        return addresses.pop()


def original(folder, row):
    """Recover the unlinked bytes from the unique object definition, verifying every RELA."""
    found = []
    fields = [(f['offset'], f['kind']) for f in row['fields']]
    for path in sorted(folder.glob('*.o')):
        obj = uc.Object(path.read_bytes())
        for names, section, pos, size in obj.functions():
            if size != row['bytes'] or row['symbol'] not in map(refs.plain, names):
                continue
            body, rels = obj.body(section, pos, size)
            if sha(body) != row['sha256']:
                continue
            require(sorted(rels) == [(a, 4) for a, _ in fields], 'object masks')
            got = [(at-pos, kind) for at, (kind, _, _) in sorted(obj.relocations(section).items())
                   if pos <= at < pos + size]
            require(got == fields, 'object relocation kinds')
            found.append(body.hex())
    require(len(found) == 1, 'non-unique unlinked definition')
    return found[0]


def descendant(link, dest, target, va, offsets):
    """Follow specific E8 rel32 instructions, keeping the first divergent descendant."""
    trace = []
    for off in offsets:
        for elf, start in ((link, dest), (target, va)):
            require(elf.read(start+off-1, 1) == b'\xe8', 'expected a direct call')
        dest, _ = link.destination(dest, off, 4, 0)
        va, _ = target.destination(va, off, 4, 0)
        n, m = link.elf.fdes[dest]['end']-dest, target.elf.fdes[va]['end']-va
        trace.append({'offset': off, 'linked': hex(dest), 'name': refs.plain(link.elf.names[dest]),
                      'bytes': n, 'target': hex(va), 'target_bytes': m})
    return trace


def linked_field(link, start, f, target):
    loc = start + f['offset']
    at = field_target(loc, link.read(loc, 4), 0, f['delta'])
    dest, imp = link.destination(start, f['offset'], f['kind'], f['delta'])
    ref = f['compiled']
    addr = int(f['to'], 16) if f['to'].startswith('0x') else None
    observed = {'operand_target': hex(at), 'to': imp or hex(dest)}
    if 'cell' in ref:
        require(refs.plain(link.elf.names[dest]) == ref['cell'] and ref['cell'].endswith('9ARGUMENTS'), 'cell symbol')
        observed['cell'] = state(link, dest)
    elif 'location' in ref:
        actual = link.location(dest)
        require(actual and [refs.path_tail(actual[0]), *actual[1:]] ==
                [refs.path_tail(ref['location'][0]), *ref['location'][1:]], 'linked source coordinate')
    elif 'function' in ref:
        size = ref['size']
        require(dest in link.elf.fdes and link.elf.fdes[dest]['end']-dest == size, 'linked callee FDE')
        code = link.read(dest, size)
        require(sha(mask(code, ref['fields'])) == ref['sha256'], 'linked callee code')
        if f['class'] == 'other':
            require(size == target.elf.fdes[addr]['end']-addr, 'changed divergent callee')
            observed['unmasked_differences'] = [i for i, (a, b) in enumerate(zip(
                mask(code, ref['fields']), mask(target.read(addr, size), ref['fields']), strict=True)) if a != b]
        if f['class'] == 'callees':
            if addr == 0x2a02000:
                observed['chain'] = descendant(link, dest, target, addr, [66, 149])
            else:
                require(addr in (0x2472d50, 0x392f780, 0x524ebc0) and 'BTreeMap' in ref['function'], 'drop')
                observed['chain'] = descendant(link, dest, target, addr, [98])
                require(descendant(link, dest, target, addr, [135])[0]['linked'] ==
                        observed['chain'][0]['linked'], 'two drop calls')
        if addr == 0x16a0650:
            observed['chain'] = descendant(link, dest, target, addr, [54])
    elif 'undefined' in ref:
        require(ref['undefined'] == (imp or link.elf.names.get(dest)), 'linked import or allocator')
    elif 'data' in ref:
        data = bytes.fromhex(ref['data'])
        require(mask(link.read(dest, len(data)), ref['pointers'], 8) == data, 'linked constant')
        for offset in ref['pointers']:
            la, ta = link.node.pointer[dest+offset], target.node.pointer[addr+offset]
            require(link.section(la) == target.section(ta), 'data pointer section')
            observed.setdefault('slots', []).append([offset, hex(la), hex(ta), link.section(la)])
    else:
        raise ValueError('unsupported field')
    return observed


def collect(target, folder):
    result = []
    library = refs.placer.library()
    for kind in ('scan', 'restore'):
        base = folder/kind
        link = Link(base/'probe')
        wanted = [start for start, (key, _, _) in ROOTS.items() if kind == key]
        rows = refs.windows(base, target, wanted, library)
        require(sorted(int(r['start'], 16) for r in rows) == sorted(wanted), 'missing object matches')
        for r in rows:
            # refs.windows also offers bytes overlaid with target displacements.
            # Discard these. Use only actual compiler objects and the resulting PIE.
            del r['body']
            start = link.caller(r)
            r['object'] = original(base, r)
            r['link'] = {'start': hex(start), 'code': link.read(start, r['bytes']).hex(),
                         'image_sha256': sha(link.elf.data), 'frame': frame(link, start)}
            for f in r['fields']:
                f['linked'] = linked_field(link, start, f, target)
            result.append(r)
    return sorted(result, key=lambda r: int(r['start'], 16))

def check(target, placed, old, r):
    start = int(r['start'], 16)
    verify.check(target, r)
    verify.check(target, old[start])
    key, _, n = ROOTS[start]
    link = r['link']
    code = bytes.fromhex(link['code'])
    original = bytes.fromhex(r['object'])
    expected = placed[start]
    actual = target.read(start, n)
    require(actual == expected, 'prior placement contradicts target')
    require(r['bytes'] == len(code) == len(original) == n, 'extent')
    require(link['frame'] == frame(target, start), 'unwind or LSDA')
    offsets = [f['offset'] for f in r['fields']]
    require(offsets == [f['offset'] for f in old[start]['fields']], 'baseline RELA offsets')
    require(mask(code, offsets) == original == mask(expected, offsets), 'compiler bytes')
    require(sha(original) == r['sha256'], 'object digest')
    dests = set()
    for f in r['fields']:
        detail, k = f['linked'], f['offset']
        at = field_target(int(link['start'], 16), code, k, f['delta'])
        require(hex(at) == detail['operand_target'], 'linked displacement')
        # The prior placements predict the slot/destination without using
        # the displacement at this caller in the captured image.
        encoded = field_target(start, expected, k, f['delta'])
        if target.section(encoded) == '.got':
            dest = target.imports.get(encoded) or hex(target.node.pointer[encoded])
        else:
            dest = target.plt.get(encoded, hex(encoded))
        require(f['to'] == dest, 'prior placement disagrees with object reference')
        if 'slots' in detail:
            for off, _, va, section in detail['slots']:
                require(target.node.pointer[int(dest, 16)+off] == int(va, 16) and
                        target.section(int(va, 16)) == section, 'constant relative pointer')
        if f['class'] == 'cell':
            cell = detail['cell']
            require(dest == hex(LIVE) and cell['address'] == detail['to'], 'argument cache target')
            require(state(target, LIVE)['sha256'] == cell['sha256'] and
                    f['compiled']['cell'].endswith('9ARGUMENTS'), 'argument cache state')
            dests.add(cell['address'])
        if f['class'] == 'other':
            require('dying_next' in f['compiled']['function'] and detail['unmasked_differences'], 'unresolved iterator')
        elif f['class'] == 'callees':
            require(bool(detail['chain']), 'unresolved descendant')
        for item in detail.get('chain', []):
            offset = item['offset']
            va = int(dest, 16)
            require(target.read(va+offset-1, 1) == b'\xe8', 'nested call')
            va, _ = target.destination(va, offset, 4, 0)
            dest = hex(va)
            require(dest == item['target'] and target.elf.fdes[va]['end']-va == item['target_bytes'], 'child target')
    require(len(dests) == 1, 'split cache')
    return sum(a == b for a, b in zip(original, actual)), sum(a == b for a, b in zip(code, actual))


def portable(rows):
    # Rebuilds in a fresh directory need not have identical VAs or a common build ID.
    result = copy.deepcopy(rows)
    for r in result:
        link = r.pop('link')
        r['frame'] = link['frame']
        for f in r['fields']:
            extra = f.pop('linked')
            if 'cell' in extra:
                f['state'] = extra['cell']['sha256']
                f['init_size'] = extra['cell']['init_size']
            if 'chain' in extra:
                f['chain'] = [{k: v for k, v in call.items() if k != 'linked'} for call in extra['chain']]
            if 'slots' in extra:
                f['slots'] = [[offset, ta, sec] for offset, _, ta, sec in extra['slots']]
            if 'unmasked_differences' in extra:
                f['differences'] = extra['unmasked_differences']
    return result


def controls(target, placed, old, rows):
    def alter(r, f):
        offset = f['offset']
        code = bytearray.fromhex(r['link']['code'])
        code[offset] ^= 1
        r['link']['code'] = code.hex()

    cases = [
        ('code', lambda r, f: r.update(object='ff'+r['object'][2:])),
        ('symbol', alter),
        ('data', lambda r, f: f.update(delta=f['delta']+1)),
        ('location', lambda r, f: f['compiled']['location'].__setitem__(1, 0)),
        ('cell', lambda r, f: f['linked']['cell'].update(sha256='0'*64)),
        ('callees', lambda r, f: f['linked']['chain'][0].update(target='0x1')),
        ('other', lambda r, f: f.update({'class': 'code'})),
        ('code', lambda r, f: f['compiled'].update(sha256='0'*64)),
        ('code', lambda r, f: r['fields'].remove(f)),
        ('code', lambda r, f: r['link']['frame'].update(lsda='0'*64)),
        ('code', lambda r, f: r['link']['frame'].update(cfa='0'*64)),
    ]
    for idx, (kind, mutate) in enumerate(cases):
        row, at = next((r, i) for r in rows for i, f in enumerate(r['fields']) if f['class'] == kind)
        bad = copy.deepcopy(row)
        mutate(bad, bad['fields'][at])
        try:
            check(target, placed, old, bad)
        except (ValueError, AssertionError, SystemExit):
            continue
        raise ValueError(f'corruption control passed: {idx}')
    return len(cases)



def independently_compiled(target, rows, folder=None):
    """Check registered sources of descendants. No extra windows are registered."""
    by_target = {int(f['to'], 16): f for r in rows for f in r['fields'] if f['to'].startswith('0x')}

    def reference(name, wanted):
        packet = WORK/('RE-002-node115-'+name)
        db = json.loads((packet/'linked-comparison.json').read_bytes())
        blob = (packet/'linked-code.bin').read_bytes()
        require(db['target_sha256'] == TARGET, 'wrong cross-reference digest')
        found = {}
        for item in db['records']:
            start = int(item['id'].split('-')[-1], 16)
            if start in wanted:
                off, size = item['offset'], item['length']
                body = blob[off:off+size]
                require(sha(body) == item['sha256'] and body == target.read(start, size)
                        and target.elf.fdes[start]['end']-start == size, 'prior compiler record')
                found[start] = item
        require(found.keys() == set(wanted), 'missing prior compiler record')
        return db, found

    # These linked independently compiled iterator variants still differ
    # from the body emitted inside this particular scanner.
    drops = {0x2472d50: 0x24495b0, 0x392f780: 0x3909c40, 0x524ebc0: 0x51ded00}
    _, iterator_rows = reference('wave20-mono-link', drops.values())
    _, drop_rows = reference('hashbrown-collections-drop-link', drops)
    for drop, addr in drops.items():
        f, it = by_target[drop], by_target[addr]
        r = iterator_rows[addr]
        require(drop_rows[drop]['unlinked_sha256'] == f['compiled']['sha256'], 'drop variant')
        require([item['destination'] for item in drop_rows[drop]['fields']
                 if item['role'] == 'callee'] == [addr, addr], 'drop reference')
        require(f['linked']['chain'][0]['linked'] == it['linked']['to'], 'iterator reference')
        require(r['build'] == 'cg2' and r['candidates'] == 1 and
                sha(mask(target.read(addr, 938), [a[0] for a in r['fields']])) == r['source_sha256']
                != it['compiled']['sha256'], 'separate iterator variant')
    print('3 iterator placements and 3 finite-search tree destructor placements rechecked')

    # A distinct ErrorImpl<String> destructor variant is already reproduced
    # outside its eight RELAs in the message-drop harness.
    packet = WORK/'RE-002-node115-hashbrown-anyhow-message-drops'
    db = json.loads((packet/'records.json').read_bytes())
    node = 0x29e1900
    item, = [r for r in db['records'] if r['start'] == node]
    pos = item['source_offset']
    raw = (packet/'bodies.bin').read_bytes()[pos:pos+item['bytes']]
    require(db['target_sha256'] == TARGET and len(raw) == 159 and len(item['relocations']) == 8 and
            item['receiver'] == 'String' and item['role'] == 'drop_in_place', 'message cleanup')
    require(raw == mask(target.read(node, len(raw)), [r['offset'] for r in item['relocations']])
            and sha(raw) == item['source_body_sha256'], 'alternate error destructor')
    child = by_target[0x2a02000]['linked']['chain'][-1]
    require(int(child['target'], 16) == node and child['bytes'] == 90 and 'MessageError' in child['name'],
            'same-link message destructor')
    print('String cleanup at 0x29e1900 has 159 bytes in the separate probe and 90 in this link')

    # In contrast, the vector growth pair has the same body templates
    # here. Check all four GOT uses of the second function in both ELFs.
    _, entry = reference('vecdeque-growth-link', [0x16a0650])
    db, follow = reference('alloc-vector-link', [0x16a0810])
    r = follow[0x16a0810]
    helper = db['source_templates'][r['source_symbol']]
    call = by_target[0x16a0650]
    nested = call['linked']['chain'][0]
    require(entry[0x16a0650]['binding'] == int(nested['target'], 16) == 0x16a0810 and
            nested['bytes'] == 233 and 'finish_grow' in nested['name'], 'grow child')
    images = [(target, 0x16a0810)]
    if folder:
        images.append((Link(folder/'scan/probe'), int(nested['linked'], 16)))
    for image, address in images:
        require(sha(mask(image.read(address, 233), [r[0] for r in helper['fields']])) ==
                helper['sha256'], 'finish_grow code')
        for off, kind, add, name in helper['fields']:
            dest, _ = image.destination(address, off, kind, add+4)
            if image is target:
                require(dest == refs.placer.JEMALLOC[name.removeprefix('_rjem_')], 'allocator entry')
            else:
                require(image.elf.symbols[name] == dest, 'linked allocator entry')
    print('vector grow 100 -> 233 bytes and 4 allocator slots rechecked in', len(images), 'ELF(s)')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--link', type=Path, help='directory created by build.sh')
    parser.add_argument('--save', action='store_true', help='record a new link in this packet')
    args = parser.parse_args()
    require(not args.save or args.link is not None, 'need input links')
    old, placed = baseline()
    target = refs.Target()
    require(uc.SHA256 == TARGET, 'wrong node')
    data = collect(target, args.link) if args.link else json.loads(RESULT.read_bytes())
    require([int(r['start'], 16) for r in data] == list(ROOTS), 'wrong roots')
    print('node', TARGET)
    print('baseline', BASE, verify.summary(list(old.values())))
    changes = Counter()
    groups = {}
    for r in data:
        a = int(r['start'], 16)
        obj, linked = check(target, placed, old, r)
        counts = Counter(f['class'] for f in r['fields'])
        category = ROOTS[a][0]
        groups.setdefault(category, set()).add(next(f['linked']['cell']['address'] for f in r['fields']
                                                    if f['class'] == 'cell'))
        print(r['start'], 'object equal', obj, 'linked equal', linked, '/', r['bytes'],
              'CFI and LSDA equal', 'fields', dict(sorted(counts.items())))
        for prior, f in zip(old[a]['fields'], r['fields'], strict=True):
            was, now = prior['class'], f['class']
            if was not in refs.SAME and was != 'cell':
                changes['resolved' if now in refs.SAME else 'remaining'] += 1
            if was in refs.SAME and now not in refs.SAME:
                changes['regressions'] += 1
    require(all(len(values) == 1 for values in groups.values()), 'more than one cache per link')
    independently_compiled(target, data, args.link)
    print('current', verify.summary(data))
    print('delta', dict(changes))
    print('controls refused', controls(target, placed, old, data))
    if args.save:
        RESULT.write_text('[\n'+',\n'.join(json.dumps(r, separators=(',', ':')) for r in data)+'\n]\n', encoding="utf-8")
        print('saved', RESULT.name, sha(RESULT.read_bytes()))
    elif args.link:
        require(portable(data) == portable(json.loads(RESULT.read_bytes())), 'rebuild mismatch')
        print('fresh compiler objects, all linked fields and recorded classifications reproduced')
    else:
        print('replayed saved observations against target and earlier placements')


if __name__ == '__main__':
    main()
