"""RE-009 #3910. Check actual links for the five save/preflight/prune callers."""
from collections import Counter
import argparse
import copy
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
LOAD = WORK/'RE-009-i3910-load-reference'
sys.path.insert(0, str(LOAD.resolve()))
import check as checkpoint  # noqa: E402
from check import (Link, TARGET, field_target, frame, mask, refs, require, sha, state, uc, verify)  # noqa: E402

RESULT = HERE/'records.json'
ARGUMENTS = 0x64f01c0
CONFIG = 0x64f0190
ROOTS = {
    0x38b3830: ('preflight', 'owned', 1401, 657, '_ZN9preflight9preflight'),
    0x38c51f0: ('prune', 'home', 3467, 1268, '_ZN15checkpoint_scan5prune'),
    0x422ebf0: ('save', 'restore', 0, 197, '_ZN8copy_evm4json'),
    0x422f320: ('save', 'restore', 197, 834, '_ZN8copy_evm5savep'),
    0x422f670: ('save', 'restore', 1031, 197, '_ZN8copy_evm5savep28_$u7b$$u7b$closure$u7d$$u7d$'),
}
PRIOR = {
    'owned': '5ae4e6d3027368efe000344bb24a46bf24ba117b9472fdd854eea3c541ff8d05',
    'home': checkpoint.PRIOR['scan'][1],
    'restore': checkpoint.PRIOR['restore'][1],
}
CACHES = {0x38b3830: (ARGUMENTS, '_ZN8copy_evm10build_mode9ARGUMENTS', 5),
          0x38c51f0: (CONFIG, '_ZN15checkpoint_scan6CONFIG', 4)}


def baseline():
    checkpoint.baseline()  # pins both the classifier and all its input records
    old = {int(r['start'], 16): r for r in json.loads((verify.RECORDS.parents[1] / 'RE-009-i3910-storage-integration/baseline' / 'records.json').read_bytes())
           if int(r['start'], 16) in ROOTS}
    table = {tuple(int(v, 16) for v in line.split('\t')[:2]): line.split('\t')[2]
             for line in verify.TABLE.read_text(encoding="utf-8").splitlines()[1:] if int(line.split('\t')[0], 16) in ROOTS}
    require(len(table) == 20 and table == {(a, f['offset']): f['class'] for a, r in old.items()
            for f in r['fields'] if f['class'] not in (*refs.SAME, 'cell')}, 'reference differences')
    placed = {}
    for family, digest in PRIOR.items():
        blob = (WORK/f'RE-009-i3910-{family}-placement/placed.bin').read_bytes()
        require(sha(blob) == digest, 'prior placement changed')
        for start, (_, which, pos, size, _) in ROOTS.items():
            if family == which:
                placed[start] = blob[pos:pos+size]
    return old, placed


def program_label():
    folder = WORK/'RE-009-node115-abci-program-label'
    db = json.loads((folder/'compiled.json').read_bytes())
    row, = [r for r in db['records'] if r['start'] == 0x15689d0]
    body = (folder/'body.bin').read_bytes()
    offsets = [r['offset'] for r in row['relocations']]
    require(db['target_sha256'] == TARGET and len(body) == 331 and len(offsets) == 10 and
            sha((folder/'probe.rs').read_bytes()) == db['source_sha256'] and
            sha(body) == row['source_body_sha256'], 'program label source')
    return body, offsets


def live(image, base):
    cell = state(image, base)
    if cell['init_size'] == 331:
        code, offsets = program_label()
        actual = image.read(int(cell['init'], 16), 331)
        require(mask(actual, offsets) == code, 'program label initializer')
        cell['init_masked'] = sha(code)
    return cell


def field(link, start, root, f, target):
    if f['class'] == 'cell':
        base, name, _ = CACHES[root]
        shift = int(f['to'], 16) - base
        at = field_target(start, link.read(start, ROOTS[root][3]), f['offset'], f['delta'])
        dest, _ = link.destination(start, f['offset'], f['kind'], f['delta'])
        require(refs.plain(link.elf.names[dest-shift]) == name, 'linked cell symbol')
        return {'operand_target': hex(at), 'to': hex(dest), 'cell': live(link, dest-shift)}
    if f['class'] in ('other', 'callees'):
        # Size and hash here compare the actual linked body to its own
        # post-LTO object. Keep the negative class against #115 unchanged.
        ref = f['compiled']
        dest, _ = link.destination(start, f['offset'], f['kind'], f['delta'])
        require(link.elf.fdes[dest]['end'] - dest == ref['size'] and
                sha(mask(link.read(dest, ref['size']), ref['fields'])) == ref['sha256'], 'linked helper')
        at = field_target(start, link.read(start, ROOTS[root][3]), f['offset'], f['delta'])
        return {'operand_target': hex(at), 'to': hex(dest)}
    return checkpoint.linked_field(link, start, f, target)


def collect(target, folder, keys=('preflight', 'prune', 'save')):
    library = refs.placer.library()
    result = []
    for key in keys:
        base = folder/key
        link = Link(base/'probe')
        wanted = [va for va in ROOTS if ROOTS[va][0] == ('prune' if key == 'scan' else key)]
        rows = refs.windows(base, target, wanted, library)
        # The two 197-byte diagnostics match the same masked body. Select by
        # compiler identity. The retained String and &str paths must differ.
        for r in rows:
            del r['body']  # discard the classifier's overlay of captured operands
            va = int(r['start'], 16)
            if r['symbol'] != ROOTS[va][-1]:
                continue
            start = link.caller(r)
            r['object'] = checkpoint.original(base, r)
            r['link'] = {'start': hex(start), 'code': link.read(start, r['bytes']).hex(),
                         'image_sha256': sha(link.elf.data), 'frame': frame(link, start),
                         'cfa_program': link.elf.frame(start)['cfa'].hex()}
            for f in r['fields']:
                f['linked'] = field(link, start, va, f, target)
            result.append(r)
    return sorted(result, key=lambda r: int(r['start'], 16))


def check(target, placed, old, row):
    start = int(row['start'], 16)
    verify.check(target, row)
    verify.check(target, old[start])
    _, _, _, size, symbol = ROOTS[start]
    require(row['symbol'] == symbol, 'selected source')
    link = row['link']
    code = bytes.fromhex(link['code'])
    original = bytes.fromhex(row['object'])
    expected = placed[start]
    actual = target.read(start, size)
    require(actual == expected, 'prior placement contradicts target')
    require(row['bytes'] == len(code) == len(original) == size, 'extent')
    compiled = bytes.fromhex(link['cfa_program'])
    expected_frame = frame(target, start)
    target_cfa = target.elf.frame(start)['cfa']
    require(sha(compiled) == link['frame']['cfa'] and
            uc.trimmed(compiled) == uc.trimmed(target_cfa) and
            dict(link['frame'], cfa=expected_frame['cfa']) == expected_frame, 'unwind or LSDA')
    offsets = [f['offset'] for f in row['fields']]
    require(offsets == [f['offset'] for f in old[start]['fields']], 'baseline RELA offsets')
    require(mask(code, offsets) == original == mask(expected, offsets), 'compiler bytes')
    require(sha(original) == row['sha256'] == old[start]['sha256'], 'object digest')
    cells = []
    for prev, f in zip(old[start]['fields'], row['fields'], strict=True):
        detail, off = f['linked'], f['offset']
        at = field_target(int(link['start'], 16), code, off, f['delta'])
        require(hex(at) == detail['operand_target'], 'linked displacement')
        encoded = field_target(start, expected, off, f['delta'])
        if target.section(encoded) == '.got':
            dest = target.imports.get(encoded) or hex(target.node.pointer[encoded])
        else:
            dest = target.plt.get(encoded, hex(encoded))
        require(f['to'] == dest, 'prior placement disagrees with object reference')
        if 'slots' in detail:
            for offset, _, va, section in detail['slots']:
                require(target.node.pointer[int(dest, 16)+offset] == int(va, 16) and
                        target.section(int(va, 16)) == section, 'constant relative pointer')
        if f['class'] == 'cell':
            base, name, count = CACHES[start]
            cell = detail['cell']
            node = live(target, base)
            shift = int(dest, 16) - base
            require(prev['class'] == 'cell' and int(prev['to'], 16) + prev['delta'] ==
                    int(dest, 16) + f['delta'], 'effective writable operand')
            require(shift + f['delta'] in (0, 8, 24) and
                    int(cell['address'], 16) + shift == int(detail['to'], 16) == at, 'cell offset')
            require(f['compiled']['cell'].removeprefix('.data.') == name and
                    cell['sha256'] == node['sha256'], 'cell state')
            if base == CONFIG:
                require(cell['init_masked'] == node['init_masked'] and cell['init_size'] == 331 and
                        node['init'] == '0x15689d0', 'program label')
            else:
                require(node['init'] == '0x1568de0' and node['init_size'] == 2364 and
                        cell['init_size'] == 2448, 'argument initializer')
            cells.append(cell)
        else:
            require(prev['to'] == dest and prev['delta'] == f['delta'], 'prior referent')
            require(prev['class'] not in refs.SAME or f['class'] in refs.SAME, 'regression')
    if start in CACHES:
        require(len(cells) == CACHES[start][2] and all(c == cells[0] for c in cells), 'split cache')
    return sum(a == b for a, b in zip(original, actual)), sum(a == b for a, b in zip(code, actual))


def diagnostics(reader, writer, failure):
    def item(row, off):
        field, = [f for f in row['fields'] if f['offset'] == off]
        return field

    require(reader['object'] == failure['object'] and reader['link']['start'] != failure['link']['start'],
            'distinct diagnostics')
    require(len({r['link']['image_sha256'] for r in (reader, writer, failure)}) == 1, 'common save link')
    edge = item(writer, 0x2e7)
    require(edge['to'] == failure['start'] and edge['linked']['to'] == failure['link']['start'] and
            edge['compiled']['sha256'] == failure['sha256'], 'save diagnostic edge')
    for r, size, text in ((reader, 20, b'serde_json::from_str: '), (failure, 19, b'savep ')):
        require(item(r, 0x13)['compiled']['size'] == size and
                bytes.fromhex(item(r, 0x33)['compiled']['data'])[1:].startswith(text), 'diagnostic type and text')
    for off in (0x3d, 0x72):
        a, b = item(reader, off), item(failure, off)
        require(a['to'] == b['to'] and a['linked']['to'] == b['linked']['to'], 'shared helper')


def controls(target, placed, old, rows):
    def alter(row, f):
        code = bytearray.fromhex(row['link']['code'])
        code[f['offset']] ^= 1
        row['link']['code'] = code.hex()

    cases = [
        ('code', lambda r, f: r.update(object='ff'+r['object'][2:])),
        ('symbol', alter),
        ('data', lambda r, f: f.update(delta=f['delta']+1)),
        ('data', lambda r, f: f['compiled'].update(data='ff'+f['compiled']['data'][2:])),
        ('location', lambda r, f: f['compiled']['location'].__setitem__(1, 0)),
        ('cell', lambda r, f: f['linked']['cell'].update(sha256='0'*64)),
        ('cell', lambda r, f: f['linked']['cell'].update(address='0x10')),
        ('code', lambda r, f: f.update(to='0x1')),
        ('code', lambda r, f: f['compiled'].update(sha256='0'*64)),
        ('code', lambda r, f: r['fields'].remove(f)),
        ('code', lambda r, f: r['link']['frame'].update(lsda='0'*64)),
        ('code', lambda r, f: r['link']['frame'].update(cfa='0'*64)),
    ]
    for idx, (kind, mutate) in enumerate(cases):
        row, at = next((r, i) for r in rows for i, f in enumerate(r['fields']) if f['class'] == kind
                       and not f['compiled'].get('pointers'))
        bad = copy.deepcopy(row)
        mutate(bad, bad['fields'][at])
        try:
            check(target, placed, old, bad)
        except (ValueError, AssertionError, SystemExit):
            continue
        raise ValueError(f'corruption control passed: {idx}')
    # Exercise both orientations of the ambiguous pair, using the classifier
    # directly without our source-symbol check.
    for first, second in ((0x422ebf0, 0x422f670), (0x422f670, 0x422ebf0)):
        row, = [r for r in rows if r['start'] == hex(first)]
        try:
            verify.check(target, dict(row, start=hex(second)))
        except (ValueError, AssertionError, SystemExit):
            continue
        raise ValueError('swapped diagnostics accepted')
    wrong = copy.deepcopy(rows[3])
    next(f for f in wrong['fields'] if f['offset'] == 0x2e7)['linked']['to'] = rows[2]['link']['start']
    try:
        diagnostics(rows[2], wrong, rows[4])
    except ValueError:
        return len(cases) + 3
    raise ValueError('incorrect diagnostic edge accepted')


def changes(old, rows, alternate, save):
    fields = ['window\tfield\tnode\tbefore\tcurrent\tcurrent_bytes\tprune_4_cgu\tprune_4_cgu_bytes']
    other = {f['offset']: f for f in alternate['fields']}
    for row in rows:
        va = int(row['start'], 16)
        for prev, f in zip(old[va]['fields'], row['fields'], strict=True):
            if prev['class'] in (*refs.SAME, 'cell'):
                continue
            alt = other[f['offset']] if va == 0x38c51f0 else {}
            fields.append('\t'.join([row['start'], hex(f['offset']), f['to'], prev['class'], f['class'],
                          str(f['compiled'].get('size', '-')), alt.get('class', '-'),
                          str(alt.get('compiled', {}).get('size', '-'))]))
    path = HERE/'changes.tsv'
    data = '\n'.join(fields) + '\n'
    if save:
        path.write_text(data, encoding="utf-8")
    else:
        require(path.read_text(encoding="utf-8") == data, 'original field keys and changes')


def main():
    # context.py shares these helpers, including the same ELF readers.
    sys.modules.setdefault('replay', sys.modules[__name__])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--link', type=Path, help='directory created by build.sh')
    parser.add_argument('--save', action='store_true', help='record a new link in this packet')
    args = parser.parse_args()
    require(not args.save or args.link is not None, 'need input links')
    old, placed = baseline()
    target = refs.Target()
    require(uc.SHA256 == TARGET, 'wrong node')
    rows = collect(target, args.link) if args.link else json.loads(RESULT.read_bytes())
    require([int(r['start'], 16) for r in rows] == list(ROOTS), 'wrong roots')
    print('node', TARGET)
    print('baseline', checkpoint.BASE, verify.summary(list(old.values())))
    delta = Counter()
    for row in rows:
        va = int(row['start'], 16)
        obj, linked = check(target, placed, old, row)
        counts = Counter(f['class'] for f in row['fields'])
        print(row['start'], 'object equal', obj, 'linked equal', linked, '/', row['bytes'],
              'extra CFI padding', len(bytes.fromhex(row['link']['cfa_program'])) - len(target.elf.frame(va)['cfa']),
              'LSDA equal', 'fields', dict(sorted(counts.items())))
        for prior, f in zip(old[va]['fields'], row['fields'], strict=True):
            was, now = prior['class'], f['class']
            if was not in refs.SAME and was != 'cell':
                delta['resolved' if now in refs.SAME else 'remaining'] += 1
            if was in refs.SAME and now not in refs.SAME:
                delta['regressions'] += 1
    diagnostics(*rows[2:])
    import context
    alternate = context.replay(target, rows, old, placed, args.link, args.save)
    changes(old, rows, alternate, args.save)
    print('current', verify.summary(rows))
    print('delta', dict(delta))
    print('controls refused', controls(target, placed, old, rows))
    if args.save:
        RESULT.write_text('[\n'+',\n'.join(json.dumps(r, separators=(',', ':')) for r in rows)+'\n]\n', encoding="utf-8")
        print('saved', RESULT.name, sha(RESULT.read_bytes()))
    elif args.link:
        require(checkpoint.portable(rows) == checkpoint.portable(json.loads(RESULT.read_bytes())), 'rebuild mismatch')
        print('fresh compiler objects, linked references and recorded classifications reproduced')
    else:
        print('replayed saved observations against target and earlier placements')


if __name__ == '__main__':
    main()
