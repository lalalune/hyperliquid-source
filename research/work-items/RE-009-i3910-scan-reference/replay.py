"""RE-009 #3910. Compare post-ThinLTO objects, their actual links and prior predictions."""
import argparse
from collections import Counter
import copy
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
W = HERE.parent
PREFIX = 'RE-009-i3910-'
REF = W / (PREFIX + 'storage-reference-check')
BASELINE_DIR = REF.parent / 'RE-009-i3910-storage-integration/baseline'
sys.path.insert(0, str(REF))
import verify  # noqa: E402
from verify import refs, require  # noqa: E402

# Reuse the sibling packet's ELF reader and checks for Rust functions, imports and data.
spec = importlib.util.spec_from_file_location('load_link', W / (PREFIX + 'load-reference') / 'check.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
sha, mask, operand = base.sha, base.mask, base.field_target
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ARCHIVE, SLOT = 0x2698000, 0x3d4a1f0
EVM = (0x3704210, 0x3704880, 0x3704e80)
GROUPS = {'archive': [ARCHIVE], 'tracker': EVM, 'slot': [SLOT]}
ROOTS = (ARCHIVE, *EVM, SLOT)
PREDICTIONS = {
    'archive': ('archive-scan-match/placed.hex', '1535b9867a0980db81bb6e88d05ecba9b0136689202e95c37938282702807e90'),
    'tracker': ('tracker-placement/placed.bin', '274720b039da768603d6489f3325a7cdca2ae4b6940c6087dc8ee9634784539e'),
    'slot': ('checkpoint-placement/anchored.bin', 'fb0971d37d95e1525d3c74934d4dbb78afde90f7e35958a61cac323405db4f33'),
}
REFERENCE = {
    'refs.py': '2d7c70993f0045805ba31866d258618438f5004a213172433ae9e03b2006d1c1',
    'verify.py': '3f7bc06d241b05aacefb0b24b4294b2104e4fd35ac65ee9cb5c02f152129401a',
    'records.json': '90a4b20ea87220510c25e02d5b68985dbca5bd79a864c5224c66967359447342',
    'differences.tsv': '5ff215fab755a7788b1933e68a9d3f70a34a94004a37248257cf1814255633f5',
}


def baseline(target):
    require(sha(Path(base.__file__).read_bytes()) ==
            '2db89163e13cb62fd017136e91a664d159f8f9dac82edc0b92715e8c012077aa', 'linked reader')
    for name, digest in REFERENCE.items():
        require(sha(((BASELINE_DIR if name in ('records.json', 'differences.tsv') else REF) / name).read_bytes()) == digest, f'changed audit {name}')
    prior = {int(r['start'], 16): r for r in json.loads((BASELINE_DIR / 'records.json').read_bytes())
             if int(r['start'], 16) in ROOTS}
    require(sorted(prior) == sorted(ROOTS), 'missing baseline')
    failures = {(a, f['offset']): f['class'] for a, r in prior.items() for f in r['fields']
                if f['class'] not in refs.SAME + ('cell',)}
    table = {}
    for line in verify.TABLE.read_text(encoding="utf-8").splitlines()[1:]:
        address, off, kind, *_ = line.split('\t')
        if int(address, 16) in prior:
            table[int(address, 16), int(off, 16)] = kind
    require(table == failures and len(table) == 16, 'baseline differences')
    predictions = {}
    for group, addresses in GROUPS.items():
        name, digest = PREDICTIONS[group]
        raw = (W / (PREFIX + name)).read_bytes()
        require(sha(raw) == digest, 'prior placement input')
        data = bytes.fromhex(raw.decode()) if name.endswith('hex') else raw
        offset = 0
        for address in addresses:
            verify.check(target, prior[address])
            size = prior[address]['bytes']
            predictions[address] = data[offset:offset + size]
            offset += size
    return prior, predictions


def field_name(image, encoded):
    if image.section(encoded) == '.got':
        return image.imports.get(encoded) or hex(image.node.pointer[encoded])
    return image.plt.get(encoded) or hex(encoded)


def linked_field(image, start, f, target):
    """Also retain the rejected function bytes when the two extents differ."""
    if f['class'] in refs.SAME + ('cell',):
        return base.linked_field(image, start, f, target)
    ref, at = f['compiled'], f['offset']
    require(f['class'] in ('other', 'callees') and 'function' in ref, 'unclassified failure')
    value = operand(start, image.read(start, at+4), at, f['delta'])
    dest, imp = image.destination(start, at, f['kind'], f['delta'])
    require(not imp and image.elf.fdes[dest]['end'] - dest == ref['size'], 'rejected helper FDE')
    raw = image.read(dest, ref['size'])
    require(sha(mask(raw, ref['fields'])) == ref['sha256'], 'rejected helper object')
    detail = {'operand_target': hex(value), 'to': hex(dest), 'rejected_code': raw.hex()}
    addr = int(f['to'], 16)
    if target.elf.fdes[addr]['end'] - addr == len(raw):
        a = mask(raw, ref['fields'])
        b = mask(target.read(addr, len(raw)), ref['fields'])
        detail['differences'] = [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]
    return detail


def gather(target, folder):
    library = refs.placer.library()
    selected, linked = [], {}
    for group, roots in GROUPS.items():
        case = folder / group
        elf = base.Link(case / 'probe')
        rows = refs.windows(case, target, roots, library)
        if group == 'archive':
            # The identity error conversion is intentionally a byte-identical control.
            rows = [r for r in rows if 'BlockReader4scan' in r['symbol'] and 'scan_' not in r['symbol']]
        require(sorted(int(r['start'], 16) for r in rows) == sorted(roots), f'{group}: roots')
        for row in rows:
            del row['body']  # The classifier overlay uses observed operands. It is never used here.
            row['harness'] = 'scan-reference-' + group
            verify.check(target, row)
            start = elf.caller(row)
            raw = bytes.fromhex(base.original(case, row))
            code = elf.read(start, row['bytes'])
            offsets = [f['offset'] for f in row['fields']]
            require(mask(code, offsets) == raw, 'link changed non-field bytes')
            fields = [dict(offset=f['offset'], **linked_field(elf, start, f, target)) for f in row['fields']]
            linked[row['start']] = dict(start=hex(start), frame=base.frame(elf, start),
                                         object=raw.hex(), code=code.hex(), image_sha256=sha(elf.elf.data), fields=fields)
            selected.append(row)
    return refs.best(selected), linked


def check_one(target, row, link, old, prediction):
    address = int(row['start'], 16)
    verify.check(target, row)
    size = row['bytes']
    require(row['start'] == old['start'] and size == old['bytes'], 'baseline extent')
    require(link['frame'] == base.frame(target, address), 'linked frame, LSDA or personality')
    linked_start, code = int(link['start'], 16), bytes.fromhex(link['code'])
    require(len(prediction) == len(code) == size, 'caller length')
    offsets = [f['offset'] for f in row['fields']]
    raw = mask(code, offsets)
    require(raw == bytes.fromhex(link['object']), 'recorded object')
    require(sha(raw) == row['sha256'] == old['sha256'], 'caller digest')
    require(raw == mask(prediction, offsets), 'unplaced compiler body')
    original = target.read(address, size)
    require(prediction == original, 'previous prediction')
    fields = link['fields']
    require([f['offset'] for f in fields] == offsets, 'linked field order')
    for f, before, detail in zip(row['fields'], old['fields'], fields, strict=True):
        off = f['offset']
        ref = f['compiled']
        require(all(f[k] == before[k] for k in ('offset', 'kind', 'delta', 'to')), 'changed field')
        predicted = operand(address, prediction, off, f['delta'])
        require(field_name(target, predicted) == f['to'], 'predicted reference')
        value = operand(linked_start, code, off, f['delta'])
        require(hex(value) == detail['operand_target'], 'new ELF displacement')
        if f['kind'] == 2 or (f['kind'] == 4 and 'function' in ref):
            require(hex(value) == detail['to'], 'direct address')
        if 'undefined' in ref and not f['to'].startswith('0x'):
            require(detail['to'] == ref['undefined'] == f['to'], 'import')
        if 'cell' in ref:
            cell = detail['cell']
            require(f['to'] == hex(base.LIVE) and ref['cell'].endswith('9ARGUMENTS'), 'cache role')
            require(cell['address'] == detail['to'] and cell['sha256'] == base.state(target, base.LIVE)['sha256'],
                    'lazy cell initial state')
        for k, _, peer, section in detail.get('slots', []):
            require(target.node.pointer[int(f['to'], 16) + k] == int(peer, 16)
                    and target.section(int(peer, 16)) == section, 'data pointer')
        if f['class'] not in refs.SAME + ('cell',):
            helper = bytes.fromhex(detail['rejected_code'])
            require(len(helper) == ref['size'] and sha(mask(helper, ref['fields'])) == ref['sha256'],
                    'rejected helper bytes')
            dest = int(f['to'], 16)
            if target.elf.fdes[dest]['end'] - dest == len(helper):
                left = mask(helper, ref['fields'])
                right = mask(target.read(dest, len(helper)), ref['fields'])
                diff = [i for i, (x, y) in enumerate(zip(left, right, strict=True)) if x != y]
                require(detail['differences'] == diff, 'divergent helper comparison')
        if before['class'] in refs.SAME:
            require(f['class'] in refs.SAME, 'regressed accepted field')
    return sum(a == b for a, b in zip(raw, original)), sum(a == b for a, b in zip(code, original))


def validate(t, before, predicted, rows, links):
    require([int(r['start'], 16) for r in rows] == list(ROOTS), 'selected caller order')
    require(set(links) == {r['start'] for r in rows}, 'link records')
    cache, statuses, sizes = set(), Counter(), Counter()
    descriptor = ['caller\toffset\tkind\tdelta\tbefore\tafter\tpredicted_base\treferent\tlinked_base\tlinked_referent']
    for r in rows:
        link = links[r['start']]
        start = int(r['start'], 16)
        nr, nl = check_one(t, r, link, before[start], predicted[start])
        n, k = r['bytes'], len(r['fields'])
        stats = Counter(f['class'] for f in r['fields'])
        statuses.update(stats)
        sizes.update(raw=nr, linked=nl, unmasked=n-4*k, size=n, fields=k)
        print(f"{start:#x}: object {nr}/{n}, linked {nl}/{n}, outside fields {n-4*k}/{n-4*k}, "
              f"{k} predictions, {sum(stats[c] for c in refs.SAME)} accepted, {stats['cell']} cell")
        for f, b, d in zip(r['fields'], before[start]['fields'], link['fields'], strict=True):
            if 'cell' in d:
                cache.add(d['cell']['address'])
            off = f['offset']
            dest = operand(start, predicted[start], off, f['delta'])
            descriptor.append('\t'.join(map(str, [r['start'], hex(off), f['kind'], f['delta'], b['class'],
                                                   f['class'], hex(dest), f['to'], d['operand_target'], d['to']])))
            if f['class'] not in refs.SAME + ('cell',):
                a = int(f['to'], 16)
                print(f"  {off:#x} {f['class']} -> {a:#x} {f['compiled']['size']} vs {t.elf.fdes[a]['end']-a} B")
                if 'differences' in d:
                    print('    unequal outside fields', len(d['differences']), 'first', d['differences'][:4])
    require(len(cache) == 1 and statuses['cell'] == 9, 'one cache shared by three trackers')
    print('Exception call sites', sum(info['frame']['sites'] for info in links.values()))
    cell = next(f['cell'] for info in links.values() for f in info['fields'] if 'cell' in f)
    print('Argument cell initializer', cell['init_size'], 'vs', base.state(t, base.LIVE)['init_size'], 'B')
    print('Totals', dict(sizes))
    print(verify.summary(rows))
    return '\n'.join(descriptor)+'\n'


def controls(t, before, predicted, rows, links):
    count = Counter()
    for r in rows:
        a = int(r['start'], 16)
        link = links[r['start']]
        def reject(name, row=r, record=link, body=predicted[a]):
            try:
                check_one(t, row, record, before[a], body)
            except ValueError:
                count[name] += 1
                return
            raise ValueError(f'accepted corruption {name}')
        for f in r['fields']:
            k = f['offset']
            for name, raw in [('new ELF', bytes.fromhex(link['code'])), ('prediction', predicted[a])]:
                buf = bytearray(raw)
                buf[k] ^= 1
                if name == 'new ELF':
                    reject(name, record=dict(link, code=buf.hex()))
                else:
                    reject(name, body=bytes(buf))
        reject('truncation', record=dict(link, code=link['code'][:-2]))
        reject('dropped operand', row=dict(r, fields=r['fields'][:-1]))
        reject('unwind', record=dict(link, frame=dict(link['frame'], lsda='')))
        reject('caller SHA', row=dict(r, sha256='0'*64))
        for name in ('code', 'location', 'cell', 'data'):
            row = copy.deepcopy(r)
            f = next((v for v in row['fields'] if v['class'] == name), None)
            if not f:
                continue
            if name == 'code':
                f['compiled']['sha256'] = '0'*64
            elif name == 'location':
                f['compiled']['location'][2] += 1
            elif name == 'data':
                f['compiled']['data'] = 'ff'+f['compiled']['data'][2:]
            else:
                f['compiled']['cell'] = 'STARTUP'
            reject(name, row=row)
    print('Refused controls', dict(count))


def portable(rows):
    copy_rows = copy.deepcopy(rows)
    for r in copy_rows:
        for f in r['fields']:
            loc = f['compiled'].get('location')
            if loc:
                loc[0] = refs.path_tail(loc[0])
    return copy_rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs='*')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = refs.Target()
    require(sha(t.elf.data) == NODE, '#115 target')
    before, predicted = baseline(t)
    print('Node #115', NODE)
    results = []
    for folder in args.builds:
        print('Build', folder)
        r, links = gather(t, folder)
        table = validate(t, before, predicted, r, links)
        results.append((r, links, table))
    if args.write:
        require(len(results) == 2 and portable(results[0][0]) == portable(results[1][0]), 'two builds must agree')
        for name, data in zip(('records.json', 'links.json'), results[0][:2], strict=True):
            (HERE / name).write_text(json.dumps(data, indent=2)+'\n', encoding="utf-8")
        (HERE / 'fields.tsv').write_text(results[0][2], encoding="utf-8")
    rows = json.loads((HERE / 'records.json').read_bytes())
    links = json.loads((HERE / 'links.json').read_bytes())
    for r, _, _ in results:
        require(portable(rows) == portable(r), 'actual compiler referents changed')
    print('Replay')
    table = validate(t, before, predicted, rows, links)
    require(table == (HERE / 'fields.tsv').read_text(encoding="utf-8"), 'field ledger')
    controls(t, before, predicted, rows, links)


if __name__ == '__main__':
    main()
