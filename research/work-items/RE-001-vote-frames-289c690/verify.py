"""RE-001 #3914. Linked serializer calls, data and CFI on node #115."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
BATCH = ITEMS / 'RE-008-node115-consensus-identity-batch-31'
RMP = ITEMS / 'RE-002-node115-rmp-encode-link'
sys.path.insert(0, str(ITEMS / 'RE-001-agent-edges-3900d60'))
from edges import compare, digest, m, require, trees

KEYS = 'QuorumStatus Q N vks hvs qst vts name hsc i'.split()


def placed(node):
    archive = (RMP / 'linked-code.bin').read_bytes()
    hits = {}
    for r in json.loads((RMP / 'linked-comparison.json').read_text())['records']:
        x = int(r['id'].split('-')[-1], 16)
        data = archive[r['offset']:r['offset'] + r['length']]
        require(digest(data) == r['sha256'] and node.read(x, len(data)) == data, 'rmp placement')
        hits[x] = r
    return hits


def fields(rel, y, size):
    out = [dict(offset=k-y, width=4, kind=r['r_info_type'], addend=r['r_addend'])
            for k, r in rel.items() if y <= k < y+size]
    if any(f['offset'] + f['width'] > size for f in out):
        raise ValueError('relocation field extends past function end')
    return out


def same_frame(a, b):
    return a[0] == b[0] and a[1].rstrip(b'\0') == b[1].rstrip(b'\0')


def bound(body, base, operands, side):
    return all(m.dest(body, base, field[0]) == field[side] for field in operands)


def check_key(source, target, size):
    key, = [k for k in KEYS if size in (0, len(k)) and source.startswith(k.encode())]
    require(target[:len(key)] == key.encode(), 'key')
    return key


def candidates(n, l, syms, funcs, rel, record, keys):
    x, size = record['start'], record['size']
    a = n.read(x, size)
    require(n.index[x]['end'] == x+size and digest(a) == record['target_body_sha256'], 'input')
    tf, left = trees.unwind(n, x, size, 0, 0)
    choices = {}
    for y, s in funcs.items():
        if s['st_size'] != size or not s.name.startswith(record['symbol'].rsplit('17h', 1)[0] + '17h'):
            continue
        b = l.read(y, size)
        mask = fields(rel, y, size)
        if not compare(b, a, mask)['relocation_qualified']:
            continue
        require([(f['offset'], f['kind']) for f in mask] ==
                [(f['offset'], f['kind']) for f in record['relocations']], 'prior field positions')
        sf, right = trees.unwind(l, y, size, 0, 0)
        require(same_frame(left, right), 'CIE or CFA')
        calls, operands = {}, []
        for (i, u, op), (j, v, verb), f in zip(m.references(a, x), m.references(b, y), mask, strict=True):
            require(i == j == f['offset'] and op == verb, 'instruction alignment')
            sym = syms.get_symbol(rel[y+i]['r_info_sym'])
            base = sym['st_value']
            kind = f['kind']
            if kind == 9:
                require(op == 'call' and f['addend'] == -4 and u == 0x64e4d08
                        and n.relative[u] == 0x2eabb50 and l.relative[v] == base
                        and 'to_hex_raw' in sym.name, 'hex GOT')
            else:
                require(base + f['addend'] + 4 == v, 'PC resolution')
            if op == 'lea':
                require(kind == 2 and l.elf.get_section(sym['st_shndx']).name == '.rodata', 'data')
                key = check_key(l.read(v, 12), n.read(u, 12), sym['st_size'])
                require(keys.setdefault(u, key) == key, 'inconsistent literal')
            else:
                require(op == 'call' and kind in (4, 9) and sym['st_info']['type'] == 'STT_FUNC'
                        and f['addend'] == -4, 'call')
                t = n.relative[u] if kind == 9 else u
                require(t in n.index and l.index[base]['end'] == base + sym['st_size']
                        and calls.setdefault(t, base) == base, 'callee')
            operands.append([i, kind, f['addend'], u, v, base])
        choices[y] = dict(calls=calls, operands=operands, frame=sf)
    require(choices, f'no candidate for {x:x}')
    return tf, choices


def reduce_choices(options, alias):
    # All references to one target helper must agree. Different target
    # helpers may map to a common layout in this smaller link.
    while True:
        domains = {}
        for choices in options.values():
            here = defaultdict(set)
            for c in choices.values():
                for t, s in c['calls'].items():
                    here[alias.get(t, t)].add(s)
            for t, vals in here.items():
                domains.setdefault(t, vals).intersection_update(vals)
                require(domains[t], 'incompatible calls')
        result = {}
        for x, choices in options.items():
            result[x] = {y: c for y, c in choices.items()
                         if all(v in domains[alias.get(t, t)] for t, v in c['calls'].items())}
            require(result[x], 'empty domain')
        if result == options:
            return result
        options = result


def ties(options):
    return sorted(hex(x) for x, choices in options.items() if len(choices) > 1)


def anchors(node, prior):
    alias = {0x3d4f6d0: 0x25e7670, 0x3d50270: 0x25e7940}
    for x, y in alias.items():
        a, b = prior[x], prior[y]
        require(a['symbol'] == b['symbol'] and a['unlinked_sha256'] == b['unlinked_sha256']
                and a['length'] == b['length'] == 713, 'prior twins')
        left, right = node.read(x, 713), node.read(y, 713)
        refs = m.references(left, x)
        require(len(refs) == 7 and [(p, op) for p, _, op in refs] ==
                [(p, op) for p, _, op in m.references(right, y)], 'twin operands')
        skip = {i for p, _, op in refs if op == 'call' for i in range(p, p+4)}
        require(len(skip) == 28 and all(left[i] == right[i] for i in range(713) if i not in skip),
                'writer mismatch')
    return alias


def run(n, prior, records, path):
    l = m.Image(path / 'x86_64-unknown-linux-gnu/release/consensus_rmp_batch31')
    l.index = {f['start']: f for f in l.fdes}
    syms = l.elf.get_section_by_name('.symtab')
    funcs = {s['st_value']: s for s in syms.iter_symbols() if s['st_info']['type'] == 'STT_FUNC'}
    rel = dict(sorted((r['r_offset'], r) for r in l.elf.get_section_by_name('.rela.text').iter_relocations()))
    options, frames, keys = {}, {}, {}
    # Each registered object must independently agree outside the very
    # same fields. Rust symbol hashes can change with the linker flags.
    objects = (BATCH / 'bodies.bin').read_bytes()
    for r in records:
        x = r['start']
        start = r['source']['offset']
        body = objects[start:start+r['size']]
        require(digest(body) == r['source']['body_sha256'] and
                compare(body, n.read(x, r['size']), r['relocations'])['relocation_qualified'],
                'original object')
        frames[x], options[x] = candidates(n, l, syms, funcs, rel, r, keys)
    local = reduce_choices(options, {})
    alias = anchors(n, prior)
    final = reduce_choices(local, alias)
    require([len(ties(g)) for g in (options, local, final)] == [36, 9, 0], 'ambiguity control')
    require(set(keys.values()) == set(KEYS), 'literal coverage')
    links, rows, bodies = {}, [], {}
    controls = Counter()
    for u, name in keys.items():
        raw = n.read(u, len(name))
        require(raw == name.encode(), 'target literal')
        for i in range(len(raw)):
            try:
                check_key(name.encode(), raw[:i] + bytes([raw[i] ^ 1]) + raw[i+1:], len(raw))
            except ValueError:
                controls['literal'] += 1
            else:
                raise ValueError('literal corruption accepted')
    for x, choices in final.items():
        (y, c), = choices.items()
        for alternative in options[x].keys() - {y}:
            try:
                reduce_choices({**options, x: {alternative: options[x][alternative]}}, alias)
            except ValueError:
                controls['inconsistent_variant'] += 1
            else:
                raise ValueError('inconsistent variant survived')
        for t, dest in c['calls'].items():
            require(links.setdefault(t, dest) == dest, 'split')
        size = funcs[y]['st_size']
        a, b = n.read(x, size), l.read(y, size)
        mask = fields(rel, y, size)
        result = compare(b, a, mask)
        # Check both encoded displacements even where the body comparator
        # permits variation. Flip each one independently on each side.
        for body, base, side in [(a, x, 3), (b, y, 4)]:
            require(bound(body, base, c['operands'], side), 'operand')
            for i, *_ in c['operands']:
                bad = body[:i] + bytes([body[i] ^ 1]) + body[i+1:]
                require(not bound(bad, base, c['operands'], side), 'redirected operand')
                controls['destination'] += 1
        for length in (size-1, size+1):
            try:
                trees.unwind(l, y, length, 0, 0)
            except ValueError:
                controls['extent'] += 1
            else:
                raise ValueError('incorrect extent accepted')
        for j in range(len(mask)):
            require(not compare(b, a, mask[:j]+mask[j+1:])['relocation_qualified'], 'missing mask')
            controls['omission'] += 1
        for i in (0, size//2, size-1):
            if any(f['offset'] <= i < f['offset']+4 for f in mask):
                continue
            bad = b[:i] + bytes([b[i] ^ 1]) + b[i+1:]
            require(not compare(bad, a, mask)['relocation_qualified'], 'code corruption')
            controls['code'] += 1
        for i in (0, 1):
            _, clean = trees.unwind(l, y, size, 0, 0)
            bad = list(clean)
            bad[i] = bytes([bad[i][0] ^ 1]) + bad[i][1:]
            require(not same_frame(clean, bad), 'frame corruption')
            controls['frame'] += 1
        bodies[y] = dict(symbol=funcs[y].name, body=b.hex(), frame=c['frame'])
        rows.append(dict(target=x, linked=y, frame=frames[x], raw=result['raw_equal_bytes'],
                         choices={k: v['calls'] for k, v in options[x].items()}, operands=c['operands']))
    helpers = {}
    for t, v in sorted(links.items()):
        size, span = n.index[t]['end']-t, funcs[v]['st_size']
        a, b = n.read(t, size), l.read(v, span)
        row = dict(linked=v, symbol=funcs[v].name, target_length=size, source_length=span,
                   target_hash=digest(a), source_hash=digest(b), status='extent')
        if t in prior:
            row.update(placement=prior[t]['id'])
        if size == span:
            mask = fields(rel, v, span)
            check = compare(b, a, mask)
            row.update(fields=mask, compiled=b.hex(), raw=check['raw_equal_bytes'],
                       differences=check['non_relocation_difference_offsets'],
                       status='outside-equal' if check['relocation_qualified'] else 'different')
        helpers[t] = row
    return dict(target_sha256=trees.SHA, text_sha256=digest(l.elf.get_section_by_name('.text').data()),
                controls=controls, remaining_before_anchors=ties(local), keys=keys,
                bodies=bodies, records=rows, helpers=helpers)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    n = m.Image(Path('artifacts/node/115/hl-node'))
    require(digest(n.data) == trees.SHA, 'target')
    n.index = {f['start']: f for f in n.fdes}
    prior = placed(n)
    records = json.loads((BATCH / 'records.json').read_text())['records']
    require(len(records) == len({r['start'] for r in records}) == 68, 'scope')
    doc = run(n, prior, records, args.build/'first')
    require(doc == run(n, prior, records, args.build/'second'), 'repeat')
    out = HERE / 'records.json'
    payload = json.dumps(doc, indent=2) + '\n'
    if args.write:
        out.write_text(payload)
    require(out.read_text() == payload, 'replay')
    print('node115', trees.SHA, 'two links', doc['text_sha256'])
    print('controls', doc['controls'])
    print('records', len(records), 'linked', len(doc['bodies']), 'keys', len(doc['keys']))
    print('raw', sum(r['raw'] for r in doc['records']), 'of', sum(r['size'] for r in records))
    print('fields', Counter(f[1] for r in doc['records'] for f in r['operands']))
    print('helpers', Counter(r['status'] for r in doc['helpers'].values()))
    print('separate rmp placements', sum('placement' in r for r in doc['helpers'].values()))
    for r in doc['records']:
        print(hex(r['target']), '->', hex(r['linked']), r['raw'], 'raw',
              len(r['choices']), 'candidates', len(r['operands']), 'operands')


if __name__ == '__main__':
    main()
