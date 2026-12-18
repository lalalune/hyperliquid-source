"""RE-005 #3912. Test local vote drop ordering and both cleanup paths."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
LINKS = HERE.parent/'RE-005-action-decoder-links-186c130'
sys.path.insert(0, str(HERE.parent/'RE-005-action-decoder-unwind-18a3bd0'))
import unwind
from extract import ROOT, archive, compare, digest, encode, original, require, rust, scope
from unwind import uw

VOTE = 0x18a3bd0
INDEX = 0x18952d0
ROLES = (267, 299, 315, 331, 421, 475, 494)
ROWS = archive()


def extract(directory):
    units = int(directory.name)
    objects = {}
    index = defaultdict(list)
    for path in sorted((directory/rust.TRIPLE/'release/deps').glob('alt_action_harness-*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        for name, body, edges in rust.read_object(path)[0]:
            index[name].append((path, body, edges))

    def definition(name, local=None):
        (path, body, edges), = [entry for entry in index[name] if local is None or entry[0] == local]
        if path not in objects:
            obj = uw.Object(path.read_bytes())
            entries = {s: (i, off, size) for names, i, off, size in obj.functions() for s in names}
            objects[path] = obj, entries, scope(path)
        obj, entries, bindings = objects[path]
        require(bindings[name] == ({0} if local else {1}), 'symbol scope')
        i, off, size = entries[name]
        code, masks = obj.body(i, off, size)
        fields = [f for f, _ in edges]
        require(code == body and masks == tuple((f['offset'], 4) for f in fields), 'object disagreement')
        frame = obj.frame(i, off)
        require(frame and frame['range'] == size, 'incomplete object unwind')
        sh, pos, end, (cie, _), back = obj._sites[i, off]
        return dict(symbol=name, unit=path.name, sha256=digest(obj.data), code=code.hex(),
                    fields=fields, refs=[v for _, v in edges], fde_offset=pos, cie_offset=back,
                    fde=obj.section(sh)[pos:end].hex(), cie=cie.hex(), personality=frame['personality'],
                    lsda=frame['lsda'].hex() if frame['lsda'] else None)

    r = ROWS[VOTE]
    (name, path, fields), = [(s, p, fs) for s in index if rust.short(s) == r['symbol']
                             for p, b, fs in index[s] if b == original(r)
                             and [f for f, _ in fs] == r['relocations']]
    refs = {f['offset']: v for f, (k, v) in fields if k == 'symbol'}
    require(refs[494] == refs[761], 'cleanup alias')
    local = {str(o): definition(refs[o], path) for o in ROLES}
    inner = {}
    for o in (475, 494):
        row = local[str(o)]
        for f, (k, sym) in zip(row['fields'], row['refs'], strict=True):
            if f['kind'] == 4 and sym != '_Unwind_Resume':
                require(k == 'symbol', 'unknown nested operand')
                inner[sym] = definition(sym)
    return dict(units=units, vote=name, refs=refs, local=local, inner=inner)


def code(row):
    return bytes.fromhex(row['code'])


def matches(image, row):
    body = code(row)
    fixed = set(range(len(body)))
    for f in row['fields']:
        off = f['offset']
        part = set(range(off, off+4))
        require(f['width'] == 4 and f['addend'] == -4 and f['kind'] in (4, 9)
                and part <= fixed and body[off:off+4] == bytes(4), 'invalid mask')
        fixed -= part
    require(len(fixed) >= 32, 'short match')
    hits = []
    for h, end in image.ends.items():
        if 0x1400000 <= h < 0x2624460 and end-h == len(body):
            target = image.body(h)
            if all(body[j] == target[j] for j in fixed):
                hits.append(h)
    return sorted(hits)


def predict(hits, parent, outcome, validator):
    # Relative order is a hypothesis about these three local graphs only.
    before = lambda o: max(h for h in hits[o] if h < parent)
    after = lambda o, lo, hi: min(h for h in hits[o] if lo < h < hi)
    index = before(494)
    dest = {315: before(315), 331: before(331), 494: index, 761: index,
            475: after(475, index, parent), 267: after(267, outcome, validator),
            299: after(299, outcome, validator)}
    asset = [h for h in hits[421] if parent < h < outcome]
    if len(asset) == 1:
        dest[421] = asset[0]
    require(dest[315] < dest[331] and dest[267] < dest[299], 'wrong order')
    return dest


def frame(node, row, a):
    t = node.fdes[a]
    slot = node.cies[t['cie']]['personality_slot']
    fde, cie = unwind.place(row, t, slot)
    target = node.frame(a)
    require(fde == node._record_bytes(t['fde']) and cie == node._record_bytes(t['cie'])
            and row['lsda'] == (target['lsda'].hex() if target['lsda'] else None), 'frame mismatch '+hex(a))
    return dict(**t, slot=slot, raw_fde=fde.hex(), raw_cie=cie.hex(), raw_lsda=row['lsda'], sites=target['sites'])


def qualify(image, row, a):
    b = code(row)
    target = image.body(a)
    metrics = compare(b, target, row['fields']) if len(b) == len(target) else None
    return dict(start=a, source_size=len(b), target_size=len(target), target_sha256=digest(target),
                metrics=metrics)


def link(image, a, body, fields, dest, kinds=(4, 9)):
    out = bytearray(body)
    left = []
    for f in fields:
        o = f['offset']
        if o not in dest:
            left.append(f)
            continue
        require(f['addend'] == -4 and f['width'] == 4 and f['kind'] in kinds
                and out[o:o+4] == bytes(4), 'unexpected relocation')
        struct.pack_into('<i', out, o, dest[o]-a-o-4)
    target = image.body(a)
    before = compare(body, target, fields)
    after = compare(out, target, left)
    require(before['relocation_qualified'] and after['relocation_qualified']
            and len(fields)-len(left) == len(dest), 'placement failed')
    for off in [0, *dest]:
        require(not compare(unwind.flip(bytes(out), off), target, left)['relocation_qualified'], 'flip survived')
    return bytes(out), dict(start=a, end=image.ends[a], before=before, after=after,
                            prior_sha256=digest(body), source_body_sha256=digest(out),
                            target_body_sha256=digest(target), relocations=left, resolved=dest)


def run(builds):
    image = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(image.data, uw.TARGET_NAMES)
    links = json.loads((LINKS/'comparison.json').read_bytes())
    prior, = [r for r in links['records'] if r['start'] == VOTE]
    start = prior['source_offset']
    body = (LINKS/'placed.bin').read_bytes()[start:start+prior['end']-VOTE]
    require(digest(body) == prior['source_body_sha256'] and links['target_sha256'] == rust.SHA,
            'wrong prior')
    require([x['units'] for x in builds] == list(rust.UNITS), 'missing build')
    primary = builds[0]['local']
    hits = {int(o): matches(image, row) for o, row in primary.items()}
    groups = {}
    for group in links['local']['checks']:
        (parent, _, outcome), (_, _, validator) = group[:2]
        dest = predict(hits, parent, outcome, validator)
        require(compare(original(ROWS[VOTE]), image.body(parent), ROWS[VOTE]['relocations'])
                ['relocation_qualified'], 'different vote')
        groups[parent] = dest
    require(len(groups) == 3 and sum(map(len, groups.values())) == 23, 'unexpected local groups')
    print('groups', {hex(p): {o: hex(h) for o, h in g.items()} for p, g in groups.items()})
    # Predict inner destinations with only the other two groups. Withhold
    # both subject map bodies, including their duplicated cleanup fields.
    dest = groups[VOTE]
    require(dest[494] == dest[761] == INDEX, 'wrong index')
    nested = {}
    for o in (475, 494):
        nested[o] = {}
        for f in primary[str(o)]['fields']:
            off = f['offset']
            address, = {image.operand(g[o], off) for p, g in groups.items() if p != VOTE}
            nested[o][off] = address
    require(nested[494][161] == nested[494][215] and
            image.pointers[nested[494][127]] == 0x635de30, 'unexpected dispatch')
    for parent, edges in groups.items():
        require(all(image.operand(parent, off) == h for off, h in edges.items()), 'local prediction')
    frames, comparisons = {}, []
    for build in builds:
        n = build['units']
        local = build['local']
        require(build['refs']['494'] == build['refs']['761'], 'wrong cleanup')
        results = {}
        for o in ROLES:
            h = dest[o]
            row = local[str(o)]
            require(row['symbol'] == build['refs'][str(o)] and
                    rust.short(row['symbol']) == ROWS[h]['symbol'], 'local symbol')
            result = qualify(image, row, h)
            results[str(o)] = result
            if n in (24, 16):
                require(result['metrics']['relocation_qualified'] and
                        code(row) == original(ROWS[h]) and row['fields'] == ROWS[h]['relocations'],
                        'local code')
                frames[h] = frame(node, row, h)
            if o in nested and result['metrics'] and result['metrics']['relocation_qualified']:
                for f, (_, symbol) in zip(row['fields'], row['refs'], strict=True):
                    if symbol in build['inner']:
                        off = f['offset']
                        address = nested[o][off]
                        inner = build['inner'][symbol]
                        res = qualify(image, inner, address)
                        results[f'{o}+{off}'] = res
                        if n in (24, 16) and address != 0x2449960:
                            require(res['metrics']['relocation_qualified'], 'nested mismatch')
                            frames[address] = frame(node, inner, address)
        print(n, {k: (v['source_size'], v['target_size']) for k, v in results.items()
                  if not v['metrics'] or not v['metrics']['relocation_qualified']})
        comparisons.append(results)
    require(len(frames) == 10 and len(code(builds[2]['local']['494'])) == 513 and
            len(code(builds[-1]['local']['475'])) == 79, 'missing controls')
    # Independent sysroot window, not a match for the decoder harness helper.
    alloc = HERE.parent/'RE-002-node115-wave20-mono-link/linked-code.bin'
    witness = alloc.read_bytes()[64892:64892+938]
    require(witness == image.body(0x2449960) and
            all(comparisons[j]['494+161']['source_size'] == 958 for j in (0, 1)), 'dying_next gap')
    records, out = [], bytearray()
    for a, raw, fields, edges in [(VOTE, body, prior['relocations'], dest),
                                  (INDEX, code(primary['494']), primary['494']['fields'], nested[494])]:
        placed, record = link(image, a, raw, fields, edges)
        record['source_offset'] = len(out)
        out.extend(placed)
        records.append(record)
        print(hex(a), record['before']['raw_equal_bytes'], record['after']['raw_equal_bytes'],
              len(placed), 'remaining', len(record['relocations']))
    _, control = link(image, dest[475], code(primary['475']), primary['475']['fields'], nested[475])
    require(control['after']['raw_equal'] and records[1]['after']['raw_equal'], 'map placement')
    for o, twin in [(299, 0x21db5b0), (421, 0x21d7520), (475, 0x1893920), (494, 0x1892250)]:
        require(twin in hits[o] and twin != dest[o] and
                all(image.operand(twin, f['offset']) == image.operand(dest[o], f['offset'])
                    for f in primary[str(o)]['fields']), 'missing same-destination twin')
    return dict(target_sha256=rust.SHA, hits=hits, groups=groups, nested=nested, frames=frames,
                builds=comparisons, independent_sha256=digest(witness), control=control,
                records=records), bytes(out)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--objects', nargs=5, type=Path)
    args = parser.parse_args()
    path = HERE/'objects.json'
    if args.objects:
        payload = encode(dict(target_sha256=rust.SHA, builds=[extract(p) for p in args.objects]))
        if args.write:
            path.write_bytes(payload)
        require(payload == path.read_bytes(), 'object drift')
    data = json.loads(path.read_bytes())
    require(data['target_sha256'] == rust.SHA, 'object target')
    print(rust.SHA, 'objects.json', digest(path.read_bytes()))
    doc, raw = run(data['builds'])
    for name, payload in [('comparison.json', encode(doc)), ('placed.bin', raw)]:
        path = HERE/name
        if args.write:
            path.write_bytes(payload)
        require(payload == path.read_bytes(), name)
        print(name, digest(payload))
