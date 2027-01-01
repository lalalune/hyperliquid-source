"""RE-005 #3912. Predict #115 Action payload data addresses and restore the owned fee-trial arm."""
import argparse
from collections import Counter, defaultdict
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name('RE-005-i3912-action-payload-links')))
import payload_links as links
from payload_links import calls, compare, data, need, sha, summarize, word

TRIAL = 0x36ab130
PARENT = 0x36b3f80
TRIAL_KEYS = [b'perpAddBaseRate', b'perpCrossBaseRate', b'spotAddBaseRate', b'spotCrossBaseRate']
CHAIN = (b'Local', b'Sandbox', b'Testnet', b'Mainnet')
PANIC = b'internal error: entered unreachable code'


def extract(directory):
    """Read the pre-link ELF sections without the node or the historical serializer archive."""
    spec = importlib.util.spec_from_file_location('alt_objects', data.ALT/'rebuild.py')
    objects = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(objects)
    result = []
    for path in sorted(directory.glob('fee_trial.fee_trial.*.rcgu.o')):
        for name, body, pairs in objects.read_object(path)[0]:
            if 'fee_trial..StartFeeTrialAction' not in name:
                continue
            refs = [[k, objects.short(v) if k == 'symbol' else v] for _, (k, v) in pairs]
            result.append(dict(symbol=objects.short(name), source_body_sha256=sha(body),
                               relocations=[f for f, _ in pairs], refers=refs, body=body.hex()))
    need(len(result) == 1, 'fee-trial object count')
    return result[0]


def trial(image, obj):
    """Bind a new compiler result to the call at index 55 in the unmasked parent."""
    [(parent, index, symbol)] = links.dispatch_edges(image)[TRIAL]
    need((parent, index) == (PARENT, 55) and '..StartFeeTrialAction$GT$' in symbol, 'trial arm')
    need(data.schema()[index] == ['Action', 'StartFeeTrial', 'type', 'startFeeTrial']
         and obj['symbol'] == '_ZN77_$LT$fee_trial..StartFeeTrialAction$u20$as$u20$serde_core..ser..Serialize$GT$9serialize',
         'trial identity')
    body = bytes.fromhex(obj['body'])
    start, end = image.exact_fde(TRIAL)
    need(len(body) == end-start == 814 and sha(body) == obj['source_body_sha256'], 'trial extent')
    links.check_fields(obj, body)
    row = dict(start=start, end=end, parent=parent, arms=[index], symbol=symbol,
               source_body_sha256=sha(body), relocations=obj['relocations'], refers=obj['refers'])
    # Compare only after extraction. The withdrawn record is a check, never the source of bytes.
    old, = [r for r in calls.audited_serializers() if r['start'] == start]
    need(all(row[k] == old[k] for k in ('symbol', 'source_body_sha256', 'relocations', 'refers')),
         'withdrawn record differs')
    layout = HERE.with_name('RE-005-i3912-alt-serializers-layouts')
    doc = json.loads((layout/'comparison.json').read_bytes())
    other, = [r for r in doc['records'] if r['start'] == start]
    pos = other['source_offset']
    need(doc['target_sha256'] == data.SHA and start in doc['registered']
         and (layout/'bodies.bin').read_bytes()[pos:pos+len(body)] == body
         and all(other[k] == row[k] for k in ('end', 'source_body_sha256', 'relocations', 'refers')),
         'parallel compiler result')
    off = image.offset(start)
    return row, body, image.blob[off:off+len(body)]


def fields(row):
    for field, (role, value) in zip(row['relocations'], row['refers'], strict=True):
        if field['kind'] == 2:
            need(role in ('bytes', 'table', 'data'), 'unknown PC32 referent')
            yield field['offset'], role, bytes.fromhex(value) if role == 'bytes' else value


def occurrences(base, ro, value):
    need(value, 'empty literal')
    pos = ro.find(value)
    while pos >= 0:
        yield base+pos
        pos = ro.find(value, pos+1)


def tables(base, ro, pool):
    """Use *all* relative destinations of each switch, including repeated cases."""
    by_first = defaultdict(list)
    for a, row in pool.items():
        for off, role, offsets in fields(row):
            if role == 'table':
                need(len(offsets) >= 2 and all(0 <= x < row['end']-a for x in offsets), 'switch bounds')
                by_first[a+offsets[0]].append((a, off, offsets))
    result = {}
    need(base % 4 == 0, 'rodata alignment')
    for i, (delta,) in enumerate(struct.iter_unpack('<i', memoryview(ro)[:len(ro)//4*4])):
        address = base+4*i
        for a, off, offsets in by_first.get(address+delta, ()):
            wanted = b''.join(struct.pack('<i', a+x-address) for x in offsets)
            if ro[4*i:4*i+len(wanted)] == wanted:
                need((a, off) not in result, 'duplicate switch')
                result[a, off] = address
    need(len(result) == sum(map(len, by_first.values())), 'missing switch')
    return result


def constants(base, ro, pool):
    """These predictions use compiler information and .rodata only."""
    names = data.schema()
    dispatch, facts = data.predict(base, ro, names, *data.compiler_inputs(names))
    anchors = facts['runs']['variant']['starts']
    families = {a: dispatch[r['parent']]['pool'] for a, r in pool.items()}
    literals = {v for row in pool.values() for _, role, v in fields(row) if role == 'bytes'}
    aligned, spans = {}, {}
    for width in data.WIDTHS:
        options = {k.encode(): v for k, v in facts['aligned'][str(width)]['candidates'].items()}
        for v in sorted(literals):
            if len(v) == width:
                options[v] = [p for p in occurrences(base, ro, v) if p % width == 0]
        selected, span = data.tightest(options)
        aligned.update(selected)
        spans[str(width)] = {k: val for k, val in span.items() if k != 'candidates'}
    # Keep the four keys as one run. The duplicate followed by Serde's
    # "struct ... with 4 elements" diagnostic is a different pool.
    run = b''.join(TRIAL_KEYS)
    runs = list(occurrences(base, ro, run))
    need(len(runs) == 6, 'four-key runs')
    fee_keys = {}
    for family, anchor in enumerate(anchors):
        local = [p for p in runs if data.nearest(anchors, p) == anchor]
        need(len(local) == 2, 'family runs')
        pos, = [p for p in local if not ro.startswith(b'struct StartFeeTrialAction with 4 elements',
                                                       p-base+len(run))]
        for v in TRIAL_KEYS:
            fee_keys[family, v] = pos
            pos += len(v)
    only = {}
    for v in sorted(literals):
        if v in aligned or v in TRIAL_KEYS or len(v) < 3:
            continue
        options = defaultdict(list)
        for p in occurrences(base, ro, v):
            options[anchors.index(data.nearest(anchors, p))].append(p)
        for family, hits in options.items():
            if len(hits) == 1:
                only[family, v] = hits[0]
    fixed = {}
    switches = tables(base, ro, pool)
    for a, row in pool.items():
        for off, role, v in fields(row):
            if role == 'table':
                fixed[a, off] = ('switch', switches[a, off])
            elif role == 'bytes':
                key = families[a], v
                if v in aligned:
                    fixed[a, off] = ('aligned', aligned[v])
                elif key in fee_keys:
                    fixed[a, off] = ('four-keys', fee_keys[key])
                elif key in only:
                    fixed[a, off] = ('unique', only[key])
    return families, fixed, dict(anchors=anchors, spans=spans, four_key_runs=runs)


def sites(pool, families):
    index = defaultdict(list)
    for a, row in pool.items():
        if a == TRIAL:
            continue
        for off, role, value in fields(row):
            if role == 'bytes':
                index[families[a], value].append((a, off))
    return index


def choices(row, refs, pool, others):
    """Sibling = different serializer of the same Rust payload in this family."""
    siblings, unrelated = defaultdict(set), defaultdict(set)
    for other, off in refs:
        peer = pool[other]
        if peer['source_body_sha256'] == row['source_body_sha256']:
            continue
        which = siblings if peer['symbol'] == row['symbol'] else unrelated
        which[word(others[other], other, off)].add(other)
    general = None
    if len(unrelated) == 1:
        address, peers = next(iter(unrelated.items()))
        if min(len({pool[p][k] for p in peers}) for k in ('symbol', 'source_body_sha256')) >= 4:
            general = address
    return siblings, general


def predict_one(a, pool, families, fixed, index, others):
    row = pool[a]
    predictions = {}
    for off, role, value in fields(row):
        prediction = fixed.get((a, off))
        peers, general = {}, None
        if role == 'bytes':
            peers, general = choices(row, index[families[a], value], pool, others)
            if len(peers) == 1:
                sibling = next(iter(peers))
                if prediction:
                    need(prediction[1] == sibling, 'fixed and sibling disagree')
                else:
                    prediction = ('sibling', sibling)
            if not prediction and not peers and general and (value == PANIC or value in CHAIN):
                prediction = ('diagnostic' if value == PANIC else 'chain', general)
        predictions[off] = (prediction, peers, general)
    return predictions


def previous():
    doc = json.loads(links.pinned(links.HERE/'comparison.json',
                                '838f3f400c64bcdb7c87c7040ed5ab7b1fdf7cd133e7a6d9c7362f876ed456d8'))
    prior = bytes.fromhex(links.pinned(links.HERE/'placed.hex',
                         '0037738f9b24b6756feddd35bdfb02ad62dff77b3c5a5f621dfe01063a4a5562').decode())
    need(doc['target_sha256'] == data.SHA, 'prior target')
    result = {}
    for n, r in enumerate(doc['records']):
        pos = r['source_offset']
        body = prior[pos:pos+r['end']-r['start']]
        need(sha(body) == r['source_body_sha256'], 'prior body')
        result[r['start']] = n, body, r['relocations']
    return result


def patch(a, source, masks, predictions):
    body = bytearray(source)
    keep = []
    for f in masks:
        off = f['offset']
        if off not in predictions:
            keep.append(f)
            continue
        need(body[off:off+4] == bytes(4), 'not an unlinked field')
        struct.pack_into('<i', body, off, predictions[off]-a-off-4)
    need(len(keep)+len(predictions) == len(masks), 'unknown field')
    return bytes(body), keep


def analyze(image, obj):
    need(sha(image.blob) == data.SHA, 'target digest')
    starts, pool, rust, raw = links.inputs(image)
    prior = previous()
    need(sorted(prior) == starts and TRIAL not in pool, 'prior selection')
    trial_row, body, target = trial(image, obj)
    # Resolve calls before adding this arm. Do not let it witness any other prediction.
    others = {p: raw[p] for p in pool if links.independent(trial_row, pool[p])}
    call_choices = links.candidates(trial_row, pool, links.peer_sites(pool), others)
    pool[TRIAL], rust[TRIAL], raw[TRIAL] = trial_row, body, target
    prior[TRIAL] = None, body, trial_row['relocations']
    section = image.named['.rodata']
    pos, base = section['offset'], section['address']
    ro = image.blob[pos:pos+section['size']]
    families, fixed, facts = constants(base, ro, pool)
    index = sites(pool, families)
    stats = {'prior': Counter(), 'trial': Counter(), 'control': Counter()}
    log = ['scope\tstart\tparent\tpool\toffset\trole\tchoice\taddress\tobserved\tsiblings(address=starts)\tcross_symbol']
    archive, records, rejected, experiment = bytearray(), [], [], Counter()
    for a, row in sorted(pool.items()):
        group = 'trial' if a == TRIAL else 'prior' if a in prior else 'control'
        # Remove the entire body class, even when different names share code.
        others = {p: raw[p] for p in pool if pool[p]['source_body_sha256'] != row['source_body_sha256']}
        result = predict_one(a, pool, families, fixed, index, others)
        updates = {}
        if a == TRIAL:
            for f, name in links.symbols(row):
                off = f['offset']
                dest = links.decide(call_choices[off])[1]
                need(f['kind'] == 4 and dest and image.exact_fde(dest)[0] == dest, 'trial branch')
                result[off] = (('call', dest), {}, None)
        pairs = list(zip(row['relocations'], row['refers'], strict=True))
        need(calls.match(image, a, rust[a], pairs) is not None, 'fixed bytes or referents')
        for f, (role, value) in pairs:
            off = f['offset']
            if off not in result:
                continue
            prediction, peers, general = result[off]
            actual = word(raw[a], a, off)
            if general is not None:
                experiment['correct' if general == actual else 'incorrect'] += 1
                if general != actual:
                    rejected.append(dict(start=a, offset=off, value=value, predicted=general, actual=actual))
            method, dest = prediction or ('open', None)
            if dest is not None:
                need(actual == dest, f'wrong {method} at {a:#x}+{off}')
                if method == 'chain':
                    key = bytes.fromhex(value)
                    need(ro.startswith(b''.join(CHAIN), dest-base-b''.join(CHAIN).index(key)), 'chain run')
                updates[off] = dest
            stats[group][method] += 1
            witnesses = ';'.join(f'{p:#x}='+','.join(map(hex, sorted(ss))) for p, ss in sorted(peers.items()))
            log.append('\t'.join(map(str, [group, hex(a), hex(row['parent']), families[a], off, role,
                                           method, hex(dest) if dest else '-', hex(actual), witnesses or '-',
                                           hex(general) if general else '-'])))
        if a not in prior or not updates:
            continue
        number, source, masks = prior[a]
        linked, keep = patch(a, source, masks, updates)
        before = compare(source, raw[a], masks)
        after = compare(linked, raw[a], keep)
        need(before['relocation_qualified'] and after['relocation_qualified']
             and after['raw_equal_bytes'] > before['raw_equal_bytes'], 'whole payload')
        if a == TRIAL:
            need(not keep and len(updates) == 16 and after['raw_equal'], 'owned trial writer')
        records.append(dict(start=a, end=row['end'], parent=row['parent'], arms=row['arms'],
                            prior_record=number, prior_sha256=sha(source), placed=len(updates),
                            source_offset=len(archive), source_body_sha256=sha(linked),
                            target_body_sha256=sha(raw[a]), before=before, after=after, relocations=keep))
        archive.extend(linked)
    report = dict(target_sha256=data.SHA, rodata_sha256=sha(ro), pools=facts, counts=stats,
                  trial_call_options=call_choices, cross_symbol=experiment, counterexamples=rejected,
                  before=summarize([r['before'] for r in records]),
                  after=summarize([r['after'] for r in records]), records=records)
    return report, archive, '\n'.join(log)+'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    path = HERE/'trial.json'
    if args.objects:
        obj = extract(args.objects/'first')
        need(extract(args.objects/'second') == obj, 'trial builds disagree')
        print('two compiler sections agree', obj['source_body_sha256'])
        if args.write:
            path.write_text(json.dumps(obj, indent=2, sort_keys=True)+'\n')
        need(json.loads(path.read_bytes()) == obj, 'compiler object drift')
    else:
        obj = json.loads(path.read_bytes())
    report, archive, log = analyze(data.model.load_image(data.NODE, data.SHA), obj)
    for name, contents in data.render(report, archive, log).items():
        if args.write:
            (HERE/name).write_text(contents)
        need((HERE/name).read_text() == contents, 'drift in '+name)
    for key in ('target_sha256', 'counts', 'cross_symbol', 'before', 'after'):
        print(key, json.dumps(report[key], sort_keys=True))
    print('remaining fields', sorted(Counter(f['kind'] for r in report['records']
                                             for f in r['relocations']).items()))
