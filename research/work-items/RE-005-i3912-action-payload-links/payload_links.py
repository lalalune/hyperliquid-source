"""RE-005 #3912. Cross-check Rust Action payload link fields on Linux x86-64 node #115."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name('RE-005-i3912-action-dispatch-calls')))
import dispatch_calls as calls
from dispatch_calls import data, need, sha
from byte_progress import compare, summarize

AUDIT = HERE.with_name('RE-005-node115-reuse-callee-audit')
MIN_PEERS = 4


def pinned(path, digest):
    content = path.read_bytes()
    need(sha(content) == digest, path.name)
    return content


def word(body, start, off):
    return start + off + 4 + struct.unpack_from('<i', body, off)[0]


def dispatch_edges(image):
    """Derive families only from previously linked Rust dispatchers and arm metadata."""
    inputs, sites, names, _ = calls.compiler()
    seen, edges = set(), defaultdict(list)
    for stage in ['enum-calls', 'rmp-fields']:
        folder = HERE.with_name('RE-005-i3912-action-' + stage)
        archive = bytes.fromhex((folder/'placed.hex').read_text())
        doc = json.loads((folder/'comparison.json').read_bytes())
        need(doc['target_sha256'] == data.SHA, 'dispatcher target')
        for row in doc['records']:
            if row['relocations']:
                continue
            start, end, pos = row['start'], row['end'], row['source_offset']
            need(start not in seen and image.exact_fde(start) == (start, end), 'dispatcher extent')
            body = archive[pos:pos+end-start]
            off = image.offset(start)
            need(body == image.blob[off:off+end-start] and
                 sha(body) == row['source_body_sha256'] == row['target_body_sha256'], 'linked dispatcher')
            seen.add(start)
            for index, field in sorted(sites[start].items()):
                need(body[field-1] == 0xe8, 'dispatcher branch')
                child = word(body, start, field)
                image.exact_fde(child)
                edges[child].append((start, index, names[index]))
    need(seen == inputs.keys() and len(seen) == 11 and len(edges) == 972
         and sum(map(len, edges.values())) == 1000, 'dispatch inventory')
    return edges


def symbols(row):
    for field, (role, value) in zip(row['relocations'], row['refers'], strict=True):
        if field['kind'] in (4, 9):
            need(role == 'symbol' and value, 'missing compiler symbol')
            yield field, value


def check_fields(row, body):
    end = 0
    for field in row['relocations']:
        off = field['offset']
        need(end <= off <= len(body)-4 and body[off:off+4] == bytes(4)
             and field['kind'] in (2, 4, 9) and field['width'] == 4 and field['addend'] == -4,
             'compiler field')
        end = off+4
    for field, name in symbols(row):
        off = field['offset']
        if field['kind'] == 4:
            need(body[off-1] in (0xe8, 0xe9), 'direct edge')
        else:
            call = body[off-2:off] == bytes.fromhex('ff15')
            load = name == 'memcpy' and body[off-3:off] == bytes.fromhex('488b2d')
            need(call or load, 'GOT operand')


def historical_indices(records):
    """Undo only the address-set change from 442b0aef64 for the old report's ordinals."""
    added = {0x2592e20, 0x25a94d0, 0x28926d0, 0x2893090, 0x3be3a60, 0x3be3f10, 0x464abb0,
             0x464b1f0, 0x46ab040, 0x46ac260, 0x5070f00, 0x5092280, 0x51789b0, 0x5179660}
    starts = sorted(({r['start'] for r in records} - added) | {0x45a7400})
    need(sha(json.dumps(starts, separators=(',', ':')).encode()) ==
         'a41bc07387712cdb3e37784a7d73a17485611d8e37e733e2b69f88816384f1cb', 'historical addresses')
    return {a: i for i, a in enumerate(starts)}


def historical_windows():
    """Recover the original registry selection from the repaired archive pointers."""
    source = json.loads((data.ALT/'comparison.json').read_bytes())
    need(source['target_sha256'] == data.SHA, 'serializer target')
    live = source['records']
    indices = historical_indices(live)
    path = str(data.ALT.relative_to(data.ROOT)/'comparison.json')
    archive = HERE.with_name('RE-005-i3912-action-compiler-windows')/'historical.json'
    windows = json.loads(archive.read_bytes())
    for row in windows:
        while row:
            if row['evidence'] == path:
                ref = row['relocations']
                index = ref['pointer'][1]
                need(ref == dict(path=path, pointer=['records', index, 'relocations']) and
                     0 <= index < len(live) and live[index]['start'] == row['start'] and
                     live[index]['end'] == row['end'] and
                     live[index]['source_body_sha256'] == row['source']['body_sha256'],
                     'repaired serializer pointer')
                ref['pointer'][1] = indices[row['start']]
            row = row.get('prior_candidate')
    text = '[\n' + ',\n'.join(json.dumps(w, separators=(',', ':')) for w in windows) + '\n]\n'
    need(sha(text.encode()) == '831c97c820e7a0afca06da9e31c29876a431f833d31231cc7d62c3e53553ecb0',
         'original compiler windows')
    return windows


def inputs(image):
    edges = dispatch_edges(image)
    archive = (data.ALT/'bodies.bin').read_bytes()[:693255]
    need(sha(archive) == '2391bb7b9eaf26be7543799e85337cb519abb1c6ce4ef4c49b6483d6c79447ad',
         'historical compiler archive')
    source = json.loads((data.ALT/'comparison.json').read_bytes())
    indices = historical_indices(source['records'])
    audit = json.loads(pinned(AUDIT/'table.json',
                              '9356d5bf1c041789e2ccab5c5ff61b919b87131f205bf35b54188f046c61c0bd'))
    need(audit['target_sha256'] == source['target_sha256'] == data.SHA, 'input target')
    excluded = {int(r['start'], 16) for r in audit['rows'] if r['verdict'] in audit['fail']}
    original = {row['start']: row for row in calls.audited_serializers()}
    pool, rust, raw = {}, {}, {}
    for row in source['records']:
        start, end, pos = row['start'], row['end'], row['source_offset']
        if start not in edges or start in excluded or row['basis'] != 'literals' or original.get(start) != row:
            continue
        if 'node115_alt_trading' not in row['symbol']:
            continue
        matching = [i for parent, i, name in edges[start] if name == row['symbol']]
        if not matching:
            continue
        parents = {p for p, _, _ in edges[start]}
        need(start not in pool and len(parents) == 1 and image.exact_fde(start) == (start, end), 'direct extent')
        pool[start] = dict(row, index=indices[start], parent=parents.pop(), arms=matching)
        body = archive[pos:pos+end-start]
        need(len(body) == end-start and sha(body) == row['source_body_sha256'], 'section hash')
        check_fields(row, body)
        rust[start] = body
        off = image.offset(start)
        raw[start] = image.blob[off:off+len(body)]
    # Check all 475 original peer records including those outside starts.txt.
    selected = [[indices[a], original[a]] for a in sorted(pool)]
    need(sha(json.dumps(selected, separators=(',', ':'), sort_keys=True).encode()) ==
         '8e19dcf7bed7dbba24e7bb24779286a19db837f9bd8aebdcc1b8e72641866d7a', 'historical peers')
    starts = [int(line, 16) for line in (HERE/'starts.txt').read_text().splitlines()]
    need(len(pool) == 475 and sorted(set(starts)) == starts and len(starts) == 328
         and set(starts) < pool.keys(), 'scope')
    return starts, pool, rust, raw


def key(row, field, name):
    # A GOT symbol names one slot here. Direct calls also need the serializer family.
    return field['kind'], name, row['parent'] if field['kind'] == 4 else None


def peer_sites(pool):
    sites = defaultdict(list)
    for start, row in pool.items():
        for field, name in symbols(row):
            sites[key(row, field, name)].append((start, field['offset']))
    return sites


def independent(a, b):
    return a['symbol'] != b['symbol'] and a['source_body_sha256'] != b['source_body_sha256']


def candidates(row, pool, sites, others):
    """No bytes from this payload symbol or any copy of this compiled body are required."""
    out = {}
    for field, name in symbols(row):
        k = key(row, field, name)
        if k not in out:
            options = defaultdict(set)
            for start, off in sites[k]:
                if independent(row, pool[start]):
                    options[word(others[start], start, off)].add(start)
            out[k] = {addr: (len({pool[a]['symbol'] for a in peers}),
                             len({pool[a]['source_body_sha256'] for a in peers}))
                      for addr, peers in sorted(options.items())}
    return {field['offset']: out[key(row, field, name)] for field, name in symbols(row)}


def decide(options, minimum=MIN_PEERS):
    if not options:
        return 'absent', None
    if len(options) > 1:
        return 'conflict', None
    addr, counts = next(iter(options.items()))
    return ('place', addr) if min(counts) >= minimum else ('sparse', None)


def predict(pool, raw):
    sites = peer_sites(pool)
    predictions = {}
    for start, row in pool.items():
        others = {a: body for a, body in raw.items() if independent(row, pool[a])}
        need(start not in others, 'self witness')
        predictions[start] = candidates(row, pool, sites, others)
    return predictions


def resolve(image, dynamic, kind, addr, name):
    """Check the complete FDE or the dynamic relocation behind a predicted slot."""
    if kind == 4:
        return 'direct', image.exact_fde(addr)[0]
    got = image.named['.got']
    need(kind == 9 and addr % 8 == 0 and got['address'] <= addr <= got['address']+got['size']-8
         and addr in dynamic, 'GOT slot')
    relocation, value, index = dynamic[addr]
    if relocation == 8:
        need(index == 0, 'relative slot')
        return 'relative', image.exact_fde(value)[0]
    need(relocation == 6 and index and value == 0, 'external slot')
    sym, strings = image.named['.dynsym'], image.named['.dynstr']
    need(sym['size'] % 24 == 0 and (index+1)*24 <= sym['size'], 'dynamic symbol')
    pos = struct.unpack_from('<I', image.blob, sym['offset']+24*index)[0]
    start = strings['offset']+pos
    end = image.blob.find(b'\0', start, strings['offset']+strings['size'])
    need(start < end and image.blob[start:end] == name.encode(), 'external name')
    return 'external', index


def place(start, body, fields, predictions):
    linked, remaining = bytearray(body), []
    for field in fields:
        off = field['offset']
        dest = decide(predictions[off])[1] if field['kind'] in (4, 9) else None
        if dest is None:
            remaining.append(field)
        else:
            struct.pack_into('<i', linked, off, dest-start-off-4)
    return bytes(linked), remaining


def analyze(image):
    need(sha(image.blob) == data.SHA, 'target digest')
    starts, pool, rust, raw = inputs(image)
    decisions = predict(pool, raw)
    dynamic = {slot: (k, value, index) for slot, k, value, index in image.relocations()}
    # Keep the outcomes of the weaker rules, including counterexamples.
    trials = {str(n): Counter() for n in (2, 3, 4, 5)}
    errors = []
    counts, extra = Counter(), Counter()
    log = ['scope\tstart\tparent\toffset\tkind\tsymbol\toptions(address:symbols:bodies)'
           '\tdecision\tobserved\tbinding\tcallee_or_dynsym']
    archive, records = bytearray(), []
    for start, row in sorted(pool.items()):
        options = decisions[start]
        selected = start in starts
        group = 'registered' if selected else 'control'
        totals = counts if selected else extra
        pairs = list(zip(row['relocations'], row['refers'], strict=True))
        need(calls.match(image, start, rust[start], pairs) is not None, 'fixed bytes, keys or tables')
        placed = 0
        for field, name in symbols(row):
            off, kind = field['offset'], field['kind']
            actual = word(raw[start], start, off)
            choices = options[off]
            for n, census in trials.items():
                _, candidate = decide(choices, int(n))
                if candidate is not None:
                    census['correct' if candidate == actual else 'incorrect'] += 1
                    if candidate != actual:
                        errors.append(dict(minimum=int(n), start=start, offset=off, symbol=name,
                                           predicted=candidate, actual=actual))
            result, dest = decide(choices)
            role, callee = '-', '-'
            if dest is not None:
                role, callee = resolve(image, dynamic, kind, dest, name)
                need(actual == dest, f'prediction {start:#x}+{off}')
                placed += 1
            totals[role if dest is not None else result] += 1
            evidence = ','.join(f'{addr:#x}:{ns}:{nb}' for addr, (ns, nb) in choices.items()) or '-'
            log.append('\t'.join(map(str, [group, hex(start), hex(row['parent']), off, kind, name, evidence,
                                           result, hex(actual), role, callee])))
        if not selected:
            continue
        body = rust[start]
        linked, masks = place(start, body, row['relocations'], options)
        before = compare(body, raw[start], row['relocations'])
        after = compare(linked, raw[start], masks)
        need(placed and before['relocation_qualified'] and after['relocation_qualified']
             and after['raw_equal_bytes'] > before['raw_equal_bytes'], 'whole payload')
        records.append(dict(start=start, end=row['end'], parent=row['parent'], arms=row['arms'],
                            compiler_record=row['index'], prior_sha256=sha(body), placed=placed,
                            source_offset=len(archive), source_body_sha256=sha(linked),
                            target_body_sha256=sha(raw[start]), before=before, after=after, relocations=masks))
        archive.extend(linked)
    report = dict(target_sha256=data.SHA, minimum=MIN_PEERS, trials=trials, counterexamples=errors,
                  registered=counts, controls=extra,
                  before=summarize([r['before'] for r in records]),
                  after=summarize([r['after'] for r in records]), records=records)
    return report, archive, '\n'.join(log)+'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, archive, log = analyze(data.model.load_image(data.NODE, data.SHA))
    for name, contents in data.render(report, archive, log).items():
        if args.write:
            (HERE/name).write_text(contents)
        need((HERE/name).read_text() == contents, 'drift in '+name)
    for key in ('target_sha256', 'minimum', 'trials', 'registered', 'controls', 'before', 'after'):
        print(key, json.dumps(report[key], sort_keys=True))
    print('remaining fields', sorted(Counter(f['kind'] for r in report['records']
                                              for f in r['relocations']).items()))
