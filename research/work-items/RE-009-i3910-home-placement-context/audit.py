"""#3910. Predict six checkpoint formatter bodies with every scored range erased."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
SIBLING = HERE.parent / 'RE-009-i3910-home-placement'
sys.path.insert(0, str(SIBLING))
from replay import HERE as FROZEN
from replay import (EARLY, LATE, SCAN, SELECT, SHA, WINDOWS, WORK, Image, Witnesses,
                    bind, check, check_fields, compare_all, holdout, metadata, nearest,
                    only, predictions, sha, template, verify_operands)


SETS = (0x23377f0, 0x457dcf0, 0x5431b10)
WRITERS = (0x25f8440, 0x41c6d50, 0x50ede10)
SCORED = {**dict.fromkeys(SETS, 'set'), **dict.fromkeys(WRITERS, 'entries')}
OLD = WORK / 'RE-009-node115-checkpoint-set-debug'
TEXT = {b'{': 'left', b'}': 'right', b', ': 'comma', b'\n': 'newline', b',\n': 'end'}


def raw(section):
    return bytes.fromhex(section['raw'])


def shape(section):
    return [[p, k, a] for p, k, a, _ in section['fields']]


def load_prior():
    # Read compiler sections and fields only. Exclude the earlier observed bindings.
    buf = bytes.fromhex((OLD / 'rebuilt.hex').read_text())
    records = json.loads((OLD / 'records.json').read_text())['records']
    result = {}
    for item in records[:6]:
        off, n = item['source_offset'], item['source_size']
        data = buf[off:off+n]
        check(sha(data) == item['source_body_sha256'], 'earlier emitted body')
        refs = [[x['offset'], x['kind'], x['addend'], None] for x in item['relocations']]
        result[item['role']] = dict(raw=data.hex(), fields=refs)
    return result


def matches(section, candidate):
    original = raw(section)
    masked = check_fields(original, section['fields'])
    return len(original) == len(candidate) and all(
        x == y or i in masked for i, (x, y) in enumerate(zip(original, candidate)))


class Disjoint(Witnesses):
    """Caller bodies are admissible here. The six formatting functions are absent."""

    def __init__(self, image):
        self.img = image
        self.sizes = defaultdict(list)
        for va, record in image.frames.items():
            if all(record['end'] <= lo or va >= image.frames[lo]['end'] for lo in SCORED):
                self.sizes[record['end'] - va].append(va)
        import capstone
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        self.edges, self.reads = {}, {}

    def find(self, section):
        return sorted(va for va in self.sizes[len(raw(section))]
                      if matches(section, self.text(va)))


def erase(image, fill):
    original = {}
    text = image.sections['.text']
    data = bytearray(image.data)
    for va in SCORED:
        n = image.frames[va]['end'] - va
        original[va] = image.read('.text', va, n)
        offset = text['offset'] + va - text['address']
        data[offset:offset+n] = bytes([fill]) * n
    image.data = data
    return original


def roles(fmt):
    names = {fmt['entries']['symbol']: 'entries', fmt['quote']['symbol']: 'quote',
             fmt['step']['symbol']: 'next'}
    for name, const in fmt['constants'].items():
        names[name] = 'pad' if const['fields'] else TEXT[raw(const)]
    check(len(names) == len(set(names.values())) == 9, 'constant aliases')
    fields = {kind: [[p, k, a, names[n]] for p, k, a, n in fmt[kind]['fields']]
              for kind in ('set', 'entries')}
    for kind in fields:
        for _, k, a, name in fields[kind]:
            check(k == (4 if name in ('entries', 'next', 'quote') else 2) and a == -4,
                  'unexpected formatter reference')
    return fields


def anchors(w, fmt, fields):
    # Four unrelated copies of each compiler shape supply the six shared data operands.
    values, peers = defaultdict(set), {}
    for kind in fields:
        peers[kind] = w.find(fmt[kind])
        check(len(peers[kind]) == 4, 'disjoint peers ' + kind)
        for va in peers[kind]:
            for p, k, _, role in fields[kind]:
                if k == 2:
                    values[role].add(w.edge(va, p))
    result = {name: only(addresses) for name, addresses in values.items()}
    for payload, role in TEXT.items():
        check(w.img.read('.rodata', result[role], len(payload)) == payload,
              'punctuation mismatch ' + role)
    table = only(x for x in fmt['constants'].values() if x['fields'])
    pad = result['pad']
    check(raw(table) == struct.pack('<QQQQQQ', 0, 24, 8, 0, 0, 0) ==
          w.img.read('.data.rel.ro', pad, 48), 'padding writer')
    methods = {}
    for (offset, kind, addend, sym), method in zip(table['fields'],
                                                  ('write_str', 'write_char', 'write_fmt'), strict=True):
        check(kind == 1 and addend == 0 and method in sym and 'PadAdapter' in sym,
              'method identity')
        recipient = w.img.got[pad + offset]
        check(matches(fmt['methods'][sym], w.text(recipient)), 'padding method ' + method)
        methods[method] = hex(recipient)
    return result, peers, methods


def predict(image, sections, prior):
    fmt = sections['formatting']
    fields = roles(fmt)
    w = Disjoint(image)
    shared, peers, methods = anchors(w, fmt, fields)
    iters = w.find(prior['next'])
    check(len(iters) == 3, 'iterator count')
    navigate = b'alloc/src/collections/btree/navigate.rs'
    first = set(w.location(navigate, 534, 47))
    second = set(w.location(navigate, 161, 36))
    locations = {}
    for it in iters:
        a, b = w.edge(it, 507), w.edge(it, 522)
        check(a in first and b in second and a not in locations, 'iterator panic locations')
        locations[a] = it
    # Select a scanner by its disjoint set reference, then use its alternate
    # Vec<String> diagnostic to resolve the concrete quoted-element callback.
    links, choices = {}, {}
    for scan in (EARLY, SCAN, LATE):
        caller = sections['callers'][WINDOWS[scan]]
        check(matches(caller, w.text(scan)), 'scanner bytes')

        def edge(role):
            return w.edge(scan, only(p for p, _, _, r in caller['fields'] if role == r))

        callback, vector = edge('set'), edge('paths_debug')
        check(callback in SETS and callback not in choices, 'unexpected scanner callback')
        msg = bytes.fromhex(caller['symbols']['empty']['literal'])
        check(image.read('.rodata', edge('empty'), len(msg)) == msg, 'empty list diagnostic')
        vec = sections['helpers']['paths_debug']
        check(matches(vec, w.text(vector)), 'Vec<String> Debug')
        table = w.edge(vector, 84)
        check(image.read('.data.rel.ro', table, 24) == struct.pack('<QQQ', 0, 8, 8),
              'element vtable')
        quote = image.got[table+24]
        check(matches(fmt['quote'], w.text(quote)) and
              image.got[w.edge(quote, 16)] == 0x1689750, 'string Debug')
        # Correspondence of the three codegen copies is a layout inference.
        writer = nearest(WRITERS, callback)
        iterator = nearest(iters, writer)
        location = edge('map_location')
        check(location in set(w.location(b'alloc/src/collections/btree/map.rs', 306, 46)) and
              iterator == locations[nearest(locations, location)] and
              edge('unwrap') == w.edge(iterator, 513) == w.edge(iterator, 528),
              'iterator data placement disagrees with code placement')
        check(writer not in choices, 'writer alias')
        choices[callback] = dict(left=shared['left'], entries=writer, right=shared['right'])
        choices[writer] = {k: shared[k] for k in ('comma', 'newline', 'pad', 'end')}
        choices[writer].update(next=iterator, quote=quote)
        links[hex(scan)] = dict(set=hex(callback), writer=hex(writer), vector=hex(vector),
                                vtable=hex(table), quote=hex(quote), step=hex(iterator))
    check(set(choices) == set(SCORED) and {choices[a]['next'] for a in WRITERS} == set(iters),
          'copy assignment')
    sources = dict(links=links, disjoint={k: list(map(hex, v)) for k, v in peers.items()},
                   padding_methods=methods, witnesses=w.reads)
    return choices, fields, sources


def leaf_frame(image, va, section):
    record = image.frames[va]
    cie, fde = record['cie'], record['fde']
    c = bytes.fromhex(section['cie'])
    f = bytearray.fromhex(section['fde'])
    check(not record['lsda'] and section['lsda'] == '' and c[9:12] == b'zR\0', 'leaf CIE')
    check(f[8:12] == bytes(4) and f[16] == 0 and
          int.from_bytes(f[12:16], 'little') == len(raw(section)), 'leaf extent')
    struct.pack_into('<Ii', f, 4, fde + 4 - cie, va - fde - 8)
    compare_all(c, image.read('.eh_frame', cie, len(c)))
    compare_all(f, image.read('.eh_frame', fde, len(f)))
    return dict(cie=hex(cie), fde=hex(fde), cie_bytes=len(c), fde_bytes=len(f),
                fde_sha256=sha(f), lsda_bytes=0)


def negative_controls(va, body, fields, choices, all_choices, target, peers):
    alternatives = 0
    for name, chosen in choices.items():
        candidates = {s[name] for s in all_choices.values() if name in s}
        if name == 'entries':
            candidates.update(int(a, 16) for a in peers['entries'])
        if name in TEXT.values():
            candidates.update(v for s in all_choices.values() for k, v in s.items() if k in TEXT.values())
        for other in candidates - {chosen}:
            check(bind(body, va, fields, choices | {name: other}) != target, 'choice collision')
            alternatives += 1
    for i, (p, k, a, n) in enumerate(fields):
        mutated = fields.copy()
        mutated[i] = [p, k, a + 1, n]
        check(bind(body, va, mutated, choices) != target, 'unchanged shifted field')
    return dict(corrupt_bytes=compare_all(bind(body, va, fields, choices), target),
                alternatives=alternatives, addend_shifts=len(fields), truncations=2)


def place(image, sections):
    prior = load_prior()
    fmt = sections['formatting']
    for current, old in [('set', 'set'), ('entries', 'entries'), ('quote', 'quoted input'),
                         ('step', 'names next')]:
        check(raw(fmt[current]) == raw(prior[old]) and shape(fmt[current]) == shape(prior[old]),
              'independent probe mismatch ' + old)
    check(not matches(fmt['set'], raw(prior['borrowed set'])), 'borrowed negative')
    check(not matches(fmt['step'], raw(prior['next'])), 'iterator negative')
    original = erase(image, 0)
    predicted, fields, evidence = predict(image, sections, prior)
    erase(image, 0xcc)
    check((predicted, fields, evidence) == predict(image, sections, prior), 'erasure disagreement')
    print('Both holdouts agree, disjoint instruction witnesses', len(evidence['witnesses']))
    out, results = bytearray(), []
    old_sets = (WORK / 'RE-009-i3910-storage-btreeset-debug-wave1/bodies.bin').read_bytes()
    check(old_sets == raw(fmt['set']) * 3, 'set baseline')
    for va in sorted(SCORED):
        kind = SCORED[va]
        obj, refs = fmt[kind], fields[kind]
        choices = predicted[va]
        body, target = raw(obj), original[va]
        linked = bind(body, va, refs, choices)
        check(len(body) == image.frames[va]['end'] - va and linked == target, 'placement')
        check(matches(obj, target), 'non-field change')
        frame = leaf_frame(image, va, obj)
        negatives = negative_controls(va, body, refs, choices, predicted, target, evidence['disjoint'])
        diff = [i for i, (x, y) in enumerate(zip(body, target)) if x != y]
        row = dict(start=va, end=va+len(linked), role=kind, source_offset=len(out),
                   raw_body_sha256=sha(body), source_body_sha256=sha(linked), target_body_sha256=sha(target),
                   raw_equal=len(body)-len(diff), raw_differences=diff, placed_equal=len(linked),
                   fields=refs, bindings={k: hex(v) for k, v in choices.items()}, relocations=[],
                   instructions=verify_operands(va, linked, refs), frame=frame, negatives=negatives)
        print(f'{va:#x} {kind} raw {row["raw_equal"]}, placed {len(linked)}/{len(linked)}, '
              f'fields {len(refs)}, masks 0, FDE {frame["fde_bytes"]}, alternate bindings {negatives["alternatives"]}')
        results.append(row)
        out.extend(linked)
    check(len(out) == 2298 and sum(len(x['fields']) for x in results) == 51, 'field totals')
    return dict(records=results, placed_sha256=sha(out), **evidence), bytes(out)


def callers(image, sections):
    # Separate holdout. The previously checked placement rules also predict
    # the operands of the single build here with all caller bodies erased.
    probes = json.loads((FROZEN / 'probes.json').read_bytes())
    source = sections['callers']
    for key, compiled in source.items():
        parent = probes[key]
        check(parent['body'] == compiled['raw'] and parent['fields'] == compiled['fields'],
              'caller or field drift ' + key)
        for role, sym in compiled['symbols'].items():
            if 'literal' in sym:
                check(sym['literal'] == parent['symbols'][role]['literal'], 'literal ' + role)
    original = holdout(image, 0)
    predicted, _ = predictions(image, probes)
    records = []
    for va in (EARLY, SELECT, SCAN, LATE):
        obj = source[WINDOWS[va]]
        linked = bind(raw(obj), va, obj['fields'], predicted[va])
        compare_all(linked, original[va])
        result = dict(start=va, end=va+len(linked), sha256=sha(linked), fields=len(obj['fields']),
                      raw_equal=sum(x == y for x, y in zip(raw(obj), linked)),
                      frame=metadata(image, va, obj))
        print(f'{va:#x} {WINDOWS[va]} raw {result["raw_equal"]}, placed {len(linked)}/{len(linked)}, '
              f'fields {len(obj["fields"])}, FDE {result["frame"]["fde_bytes"]}, '
              f'LSDA {result["frame"]["lsda_bytes"]}')
        records.append(result)
    check(sum(r['end']-r['start'] for r in records) == 10412 and
          sum(r['fields'] for r in records) == 306, 'caller totals')

    # Do not conceal the three transitive disagreements or use a helper address
    # from an operand being predicted as evidence for that same operand.
    results = {}
    for name, section in sections['helpers'].items():
        check(source['scan']['symbols'][name]['name'].removeprefix('.text.') == section['symbol'],
              'helper reference')
        address = predicted[SCAN][name]
        if only({k for _, k, _, role in source['scan']['fields'] if role == name}) == 9:
            address = image.got[address]
        size = image.frames[address]['end'] - address
        target = image.read('.text', address, size)
        ok = matches(section, target)
        check(ok == (name not in ('is_file', 'is_dir', 'dying')), 'helper status ' + name)
        diff = [i for i, (x, y) in enumerate(zip(raw(section), target)) if x != y]
        outside = sorted(set(diff) - check_fields(raw(section), section['fields']))
        results[name] = dict(address=hex(address), source_size=len(raw(section)), target_size=size,
                             raw_equal=size-len(diff) if size == len(raw(section)) else None,
                             nonfield_differences=len(outside) if size == len(raw(section)) else None,
                             equal_outside_fields=ok)
    for name in ('home', 'marker', 'set'):
        obj = sections['formatting'][name] if name == 'set' else sections['helpers'][name]
        check(obj['symbol'] == source['scan']['symbols'][name]['name'].removeprefix('.text.'),
              'scanner symbol ' + name)
        old, refs = template(name, {})
        check(old == raw(obj) and list(map(list, refs)) == shape(obj), 'external template ' + name)
    print('Scan helper forms', sum(x['equal_outside_fields'] for x in results.values()),
          'qualified of', len(results), 'excluding separately placed set and writer')
    return dict(records=records, helpers=results)


def check_registry():
    windows = [w for p in ('research/byte-windows.json', 'research/byte-windows/fp-storage.json')
               for w in json.loads(Path(p).read_bytes())['windows']]
    for va, kind in SCORED.items():
        window = only(row for row in windows if row['start'] == va and row['target'] == 'node115')
        dep, size = ('rust-alloc', 181) if kind == 'set' else ('rust-core', 585)
        check(window['component'] == 'storage' and window['dependency'] == dep and
              window['end'] == va+size, 'ownership or extent')
    print('Six existing storage dependencies retain their owners and extents')


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--sections', type=Path, default=HERE / 'sections.json')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--registry', action='store_true')
    args = parser.parse_args()
    print('RE-009 #3910 checkpoint diagnostics, node #115', SHA)
    sections = json.loads(args.sections.read_bytes())
    reference = json.loads((HERE / 'sections.json').read_bytes())
    for group in ('helpers', 'callers', 'formatting'):
        check(sections[group].keys() == reference[group].keys(), 'section set')
        for name, obj in sections[group].items():
            if name in ('methods', 'constants'):
                continue
            old = reference[group][name]
            check(raw(obj) == raw(old) and shape(obj) == shape(old), 'section drift ' + name)
    print('Object record', sha(args.sections.read_bytes()))
    image = Image(Path('artifacts/node/115/hl-node'), target=True)
    saved = image.data
    proof, out = place(image, sections)
    image.data = saved
    context = callers(image, sections)
    result = dict(target_sha256=SHA, context=context, **proof)
    files = {'placed.bin': out, 'comparison.json': (json.dumps(result, sort_keys=True, indent=2)+'\n').encode()}
    if args.registry:
        check_registry()
    for name, data in files.items():
        if args.write:
            (HERE / name).write_bytes(data)
        check(data == (HERE / name).read_bytes(), 'drift ' + name)
        print(sha(data), name)
    print('PASS caller and formatter holdouts, runtime table, metadata, mutation controls')


if __name__ == '__main__':
    main()
