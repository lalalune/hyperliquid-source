"""Fresh post-LTO object and ELF comparisons for the lower checkpoint selector."""
import argparse
import copy
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SAVE = Path('research/work-items/RE-009-i3910-save-reference')
sys.path.insert(0, str(SAVE.resolve()))
import replay as previous  # noqa: E402
from replay import (Link, TARGET, checkpoint, field_target, frame, mask, refs,
                    require, sha, uc, verify)  # noqa: E402

SELECTOR = 0x25d3f20
ROOTS = {SELECTOR: 'selector'}
CHANGES = {SELECTOR: [0x14b, 0x73b, 0x8e4]}
PINS = {'context.json': '389f7b449f87e245fabd716613774dfcaedcb15056c6b392d27c3f6274afb143',
        'records.json': 'cb96be1c03f568abed3d555e126066e8970ef9cf86068147887ee64d1444b05b',
        'replay.py': 'f7cbc1db790d834b9a22e0d874fd29c1d2a6c771f390ef4ec6f3918e01fee4cd',
        'inputs.py': '5d69bda5b74c2639cf214017db4a49f3e0ee86c7dde6290ae4bc91f9633f6711',
        'context.py': '5aa4bf07d1b880de4d1bbd8f57cdcff89b851a2942a2be3527bf7eacdd9cc819'}
RECORDS, HELPERS = HERE/'records.json', HERE/'helpers.json'


def find(row, offset):
    f, = [f for f in row['fields'] if f['offset'] == offset]
    return f


def baseline():
    for name, digest in PINS.items():
        require(sha((SAVE/name).read_bytes()) == digest, f'changed save input {name}')
    rows = json.loads((SAVE/'records.json').read_bytes()) + json.loads((SAVE/'context.json').read_bytes())['scanners']
    old = {int(r['start'], 16): r for r in rows}
    base, placed = previous.baseline()
    scans, scanned = checkpoint.baseline()
    base.update(scans)
    placed.update(scanned)
    return old, base, placed


def graph(target, row):
    """Expected edges from actual direct calls, retaining repeated uses."""
    addr = int(row['start'], 16)
    if addr == SELECTOR:
        return {addr: [(k, 0x2a02000) for k in CHANGES[addr]] +
                      [(k, 0x24495b0) for k in (0x9be, 0xa0b, 0xae1, 0xb2a)] + [(0xd5c, 0x2472d50)],
                0x2a02000: [(66, 0x2a020b0)], 0x2a020b0: [(149, 0x29e1900)],
                0x2472d50: [(98, 0x24495b0), (135, 0x24495b0)]}


def object_definition(folder, link, start):
    """Find the unique emitted form at a linked entry by symbol, size and all unmasked bytes."""
    size = link.elf.fdes[start]['end'] - start
    name = refs.plain(link.elf.names[start])
    code = link.read(start, size)
    definitions = set()
    for path in folder.glob('*.o'):
        obj = uc.Object(path.read_bytes())
        for names, sec, pos, n in obj.functions():
            if size != n or name not in map(refs.plain, names):
                continue
            body, rels = obj.body(sec, pos, n)
            offsets = [k for k, width in sorted(rels) if width == 4]
            if len(offsets) != len(rels) or mask(code, offsets) != body:
                continue
            fields = tuple((a-pos, kind) for a, (kind, _, _) in sorted(obj.relocations(sec).items())
                           if pos <= a < pos + n)
            require([k for k, _ in fields] == offsets, 'helper relocations')
            definitions.add((fields, body))
    (fields, body), = definitions
    return {'start': hex(start), 'symbol': name, 'code': code.hex(), 'object_sha256': sha(body),
            'relocations': list(map(list, fields))}


def collect(target, folder, starts):
    library = refs.placer.library()
    rows, helpers = [], {}
    for addr in starts:
        root = folder/ROOTS[addr]
        link = Link(root/'probe')
        row, = refs.windows(root, target, [addr], library)
        del row['body']  # discard the classifier's operand overlay
        start = link.caller(row)
        row['object'] = checkpoint.original(root, row)
        row['link'] = {'start': hex(start), 'code': link.read(start, row['bytes']).hex(),
                       'image_sha256': sha(link.elf.data), 'frame': frame(link, start)}
        for f in row['fields']:
            f['linked'] = checkpoint.linked_field(link, start, f, target)
        entries, witnesses = {addr: start}, {}
        for parent, children in graph(target, row).items():
            for k, child in children:
                dest, _ = link.destination(entries[parent], k, 4, 0)
                require(dest == entries.setdefault(child, dest), 'split linked child')
                if hex(child) not in witnesses:
                    witnesses[hex(child)] = object_definition(root, link, dest)
        helpers[hex(addr)] = witnesses
        rows.append(row)
    return rows, helpers


def edges(target, row, witnesses):
    addr = int(row['start'], 16)
    expected = graph(target, row)
    require(set(witnesses) == {hex(child) for group in expected.values() for _, child in group},
            'missing or extraneous helper')
    for key, helper in witnesses.items():
        va = int(key, 16)
        size = target.elf.fdes[va]['end'] - va
        code = bytes.fromhex(helper['code'])
        fields = [k for k, _ in helper['relocations']]
        require(fields == sorted(set(fields)) and all(0 <= k <= size - 4 for k in fields)
                and all(a + 4 <= b for a, b in zip(fields, fields[1:])), 'helper masks')
        require(len(code) == size and helper['object_sha256'] == sha(mask(code, fields)) ==
                sha(mask(target.read(va, size), fields)), f'helper body {key}')
    for parent, children in expected.items():
        data = row['link'] if parent == addr else witnesses[hex(parent)]
        start = int(data['start'], 16)
        code = bytes.fromhex(data['code'])
        for k, child in children:
            helper = witnesses[hex(child)]
            if parent == addr:
                f = find(row, k)
                ref = f['compiled']
                require(f['class'] == 'code' and f['delta'] == 0 and f['kind'] == 4 and
                        f['linked']['to'] == helper['start'] and ref['function'] == helper['symbol'] and
                        ref['sha256'] == helper['object_sha256'] and ref['fields'] ==
                        [o for o, _ in helper['relocations']], 'direct helper identity')
            else:
                require([k, 4] in data['relocations'], 'nested relocation')
            require(code[k-1] == 0xe8 and target.read(parent+k-1, 1) == b'\xe8' and
                    field_target(start, code, k) == int(helper['start'], 16) and
                    target.destination(parent, k, 4, 0) == (child, None), 'direct call targets')
    if addr == SELECTOR:
        drop = witnesses['0x29e1900']
        require('MessageError' in drop['symbol'] and 'String' in drop['symbol'] and
                drop['object_sha256'] == 'cd4ab21a7283b18a3c7744eee325a470a19c1f4e7be092294c0f8eac796086ea',
                'String receiver')


def check(target, row, witnesses, baseline, quiet=False):
    prior, old, placed = baseline
    va = int(row['start'], 16)
    before = prior[va]
    checker = checkpoint
    checker.check(target, placed, old, before)
    require(all(f['class'] in (*refs.SAME, 'cell') for f in row['fields']), 'unresolved code')
    a, b = checker.check(target, placed, old, row)
    require(row['symbol'] == before['symbol'] and row['object'] == before['object'], 'same complete caller')
    delta = []
    for prior_field, now in zip(before['fields'], row['fields'], strict=True):
        k = now['offset']
        keys = ('offset', 'delta', 'to', 'kind')
        require(all(now[key] == prior_field[key] for key in keys), f'changed field {k:#x}')
        if k in CHANGES[va]:
            require(prior_field['class'] in ('callees', 'other') and now['class'] == 'code',
                    f'failed improvement {k:#x}')
            delta.append(k)
        else:
            require(now['class'] == prior_field['class'], f'regression {k:#x}')
    require(delta == CHANGES[va], 'missing changed field')
    cells = [f['linked']['cell'] for f in row['fields'] if f['class'] == 'cell']
    state = checkpoint.state(target, 0x64f01c0)
    require(len(cells) == 15 and all(cell == cells[0] for cell in cells) and
            cells[0]['init_size'] == 2448 and state['init_size'] == 2364 and
            state['init'] == '0x1568de0', 'argument initializer')
    edges(target, row, witnesses)
    if not quiet:
        equal = sum(f['class'] in refs.SAME for f in row['fields'])
        old_count = sum(f['class'] in refs.SAME for f in before['fields'])
        cells = sum(f['class'] == 'cell' for f in row['fields'])
        masked = row['bytes'] - 4*len(row['fields'])
        print(hex(va), f'raw object {a}, linked {b}, total {row["bytes"]}, non-RELA {masked}/{masked}')
        print(f'  fields {old_count} -> {equal} of {len(row["fields"])}, cells {cells},',
              'changed', [hex(k) for k in delta], 'sites', row['link']['frame']['sites'])
        for key, h in witnesses.items():
            print(f'  {key} {len(h["code"])//2} bytes, {len(h["relocations"])} RELAs, {h["object_sha256"]}')


def controls(target, records, helpers, base):
    def flip(obj, key, n):
        code = bytearray.fromhex(obj[key])
        code[n] ^= 1
        obj[key] = code.hex()
    for row in records:
        va = int(row['start'], 16)
        first = CHANGES[va][0]
        def referent(r):
            return find(r, first)
        def leaf(h):
            return h['0x29e1900']
        controls = {
            'compiler object': lambda r, h: flip(r, 'object', 0),
            'linked caller': lambda r, h: flip(r['link'], 'code', 0),
            'linked operand': lambda r, h: flip(r['link'], 'code', first),
            'destination': lambda r, h: referent(r).update(to='0x0'),
            'field class': lambda r, h: referent(r).update({'class': 'callees'}),
            'field omitted': lambda r, h: r['fields'].remove(referent(r)),
            'unwind': lambda r, h: r['link']['frame'].update(cfa=''),
            'exception table': lambda r, h: r['link']['frame'].update(lsda=''),
            'helper code': lambda r, h: flip(leaf(h), 'code', 0),
            'helper masks': lambda r, h: leaf(h)['relocations'].pop(),
            'nested destination': lambda r, h: leaf(h).update(start='0x0'),
        }
        if va == SELECTOR:
            controls['writable cell'] = lambda r, h: next(
                f['linked']['cell'] for f in r['fields'] if f['class'] == 'cell').update(sha256='')
            controls['source location'] = lambda r, h: next(
                f['compiled']['location'] for f in r['fields'] if f['class'] == 'location').__setitem__(1, 0)
            controls['initializer'] = lambda r, h: next(
                f['linked']['cell'] for f in r['fields'] if f['class'] == 'cell').update(init_size=2364)
            controls['iterator'] = lambda r, h: flip(h['0x24495b0'], 'code', 0)
            controls['constructor call'] = lambda r, h: flip(h['0x2a020b0'], 'code', 149)
        for name, damage in controls.items():
            bad, damaged = copy.deepcopy(row), copy.deepcopy(helpers[row['start']])
            damage(bad, damaged)
            try:
                check(target, bad, damaged, base, True)
            except ValueError:
                continue
            raise ValueError('accepted ' + name)
        print(row['start'], 'rejected', len(controls), 'controls:', ', '.join(controls))


def portable(helpers):
    return {key: {k: {i: h[i] for i in ('symbol', 'object_sha256', 'relocations')} for k, h in v.items()}
            for key, v in helpers.items()}


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--link', type=Path)
    parser.add_argument('--save', action='store_true')
    opts = parser.parse_args()
    require(not opts.save or opts.link, 'recording requires fresh objects')
    base = baseline()
    target = refs.Target()
    require(sha(target.elf.data) == TARGET, 'wrong capture')
    print('Linux x86-64 node #115 SHA-256', TARGET)
    if opts.link:
        rows, helpers = collect(target, opts.link, ROOTS)
    else:
        rows, helpers = json.loads(RECORDS.read_bytes()), json.loads(HELPERS.read_bytes())
    require([int(row['start'], 16) for row in rows] == list(ROOTS) and
            set(helpers) == set(map(hex, ROOTS)), 'caller inventory')
    for row in rows:
        check(target, row, helpers[row['start']], base)
    controls(target, rows, helpers, base)
    print(verify.summary(rows))
    if opts.save:
        for path, data in [(RECORDS, rows), (HELPERS, helpers)]:
            path.write_text(json.dumps(data, separators=(',', ':'))+'\n')
            print('saved', path.name, sha(path.read_bytes()))
    elif opts.link:
        require(checkpoint.portable(rows) == checkpoint.portable(json.loads(RECORDS.read_bytes())),
                'changed portable records')
        require(portable(helpers) == portable(json.loads(HELPERS.read_bytes())), 'changed helper evidence')
        print('fresh classifier, linked caller, helper objects and portable records agree')


if __name__ == '__main__':
    main()
