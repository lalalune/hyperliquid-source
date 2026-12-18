#!/usr/bin/env python3
'''Which unmatched node 115 functions look like Rust alloc code? Static reading only; the target is never run.

Each .text unwind range becomes a set of hashed 4-grams of (mnemonic, operand kinds). The nearest registered body by
IDF-weighted cosine lends its owner. The hold-out predicts every registered body from the others, with bodies of the same
token sequence excluded, and gives the precision of each similarity band.
'''
import bisect, collections, csv, hashlib, json, multiprocessing, os, struct, sys
from pathlib import Path

import capstone
import numpy as np

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BANDS = [0, .2, .3, .4, .5, .6, .7, .8, .9]
SPACE = 1 << 22
STATE = {}


def kind(operands):
    out = ''
    for part in operands.split(', ') if operands else ():
        out += ('r' if 'rip' in part else 'm') if '[' in part else 'i' if part[0] in '0123456789-' else 'x' if 'mm' in part else 'g'
    return out


def tokens(chunk):
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    data, base, offset = STATE['text']
    memo, rows = {}, []
    for start, end in chunk:
        at = offset + start - base
        words = [m + kind(o) for _, _, m, o in engine.disasm_lite(data[at:at + end - start], start) if m not in ('nop', 'int3')]
        for w in words:
            if w not in memo:
                memo[w] = int(hashlib.md5(w.encode()).hexdigest()[:8], 16)
        h = [memo[w] for w in words]
        p = 1000003
        grams = {(h[i] * p ** 3 + h[i + 1] * p ** 2 + h[i + 2] * p + h[i + 3]) % SPACE for i in range(len(h) - 3)}
        rows.append((start, end, hashlib.md5(' '.join(words).encode()).hexdigest(), np.array(sorted(grams), dtype=np.int64)))
    return rows


def nearest(query):
    index, hold = query
    start, _, code, grams = STATE['rows'][index]
    if not len(grams):
        return start, 0.0, None
    idf, ptr, docs, norm, corpus = (STATE[k] for k in ('idf', 'ptr', 'docs', 'norm', 'corpus'))
    score = np.zeros(len(corpus))
    for g in grams:
        if ptr[g] < ptr[g + 1]:
            score[docs[ptr[g]:ptr[g + 1]]] += idf[g] ** 2
    score /= norm * np.sqrt((idf[grams] ** 2).sum())
    if hold:
        score[STATE['same'][code]] = -1
    best = int(np.argmax(score))  # lowest address on a tie
    return (start, round(float(score[best]), 4), STATE['rows'][corpus[best]][0]) if score[best] > 0 else (start, 0.0, None)


def run():
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('target digest')
    ranges = sorted((r['start'], r['end']) for r in fde_extents(data)[1] if r['section'] == '.text')
    shoff, = struct.unpack_from('<Q', data, 40)
    size, count, names = struct.unpack_from('<HHH', data, 58)
    heads = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * size) for i in range(count)]
    text, = [h for h in heads if h[3] <= ranges[0][0] < h[3] + h[5] and h[1] == 1]
    STATE['text'] = data, text[3], text[4]
    fork = multiprocessing.get_context('fork')
    workers = min(8, os.cpu_count() or 1)
    with fork.Pool(workers) as pool:
        STATE['rows'] = rows = [r for part in pool.imap(tokens, [ranges[i:i + 300] for i in range(0, len(ranges), 300)]) for r in part]
    extent = dict(ranges)
    position = {r[0]: i for i, r in enumerate(rows)}
    registry = load_registry(ROOT)['windows']
    owner, spans = {}, []
    for w in registry:
        if w['target'] != 'node115':
            continue
        spans.append((w['start'], w['end']))
        if w.get('comparison_mode') != 'extent-mismatch' and extent.get(w['start']) == w['end']:
            owner[w['start']] = (w.get('dependency') or 'first-party', w['id'])
    spans.sort()
    opens = [s for s, _ in spans]
    reach = list(np.maximum.accumulate([e for _, e in spans]))

    def touched(start, end):
        return bisect.bisect_left(opens, end) > 0 and reach[bisect.bisect_left(opens, end) - 1] > start

    corpus = [position[s] for s in sorted(owner) if len(rows[position[s]][3])]
    docs = np.concatenate([np.full(len(rows[i][3]), k) for k, i in enumerate(corpus)])
    grams = np.concatenate([rows[i][3] for i in corpus])
    order = np.argsort(grams, kind='stable')
    ptr = np.searchsorted(grams[order], np.arange(SPACE + 1))
    idf = np.log((len(corpus) + 1) / (np.diff(ptr) + 1.0)) + 0.1
    same = collections.defaultdict(list)
    for k, i in enumerate(corpus):
        same[rows[i][2]].append(k)
    STATE.update(docs=docs[order], ptr=ptr, idf=idf, corpus=corpus, same=same,
                 norm=np.array([np.sqrt((idf[rows[i][3]] ** 2).sum()) for i in corpus]))
    free = [position[s] for s, e in ranges if s not in owner and not touched(s, e)]
    with fork.Pool(workers) as pool:
        held = pool.map(nearest, [(i, True) for i in corpus], chunksize=50)
        open_ = pool.map(nearest, [(i, False) for i in free], chunksize=50)
    return owner, extent, held, open_


def band(value):
    return bisect.bisect_right(BANDS, value) - 1


def report(owner, extent, held, open_, listed):
    alloc = lambda s: s is not None and owner[s][0] == 'rust-alloc'
    table = []
    for b, low in enumerate(BANDS):
        h = [(s, t) for s, v, t in held if band(v) == b]
        o = [(s, t) for s, v, t in open_ if band(v) == b]
        yes = [s for s, t in h if alloc(t)]
        no = [s for s, t in h if not alloc(t)]
        named = [s for s, t in o if alloc(t)]
        table.append({'from': low, 'held_named_alloc': len(yes), 'of_which_alloc': sum(map(alloc, yes)),
                      'held_named_other': len(no), 'of_which_alloc_missed': sum(map(alloc, no)),
                      'open_named_alloc': len(named), 'open_named_alloc_bytes': sum(extent[s] - s for s in named),
                      'open_named_other': len(o) - len(named),
                      'listed_named_alloc': sum(s in listed for s in named), 'listed_open': sum(s in listed for s, _ in o)})
    mine = [s for s in owner if alloc(s)]
    return {'schema_version': 1, 'issue': 3929, 'target_sha256': SHA, 'registered_alloc': len(mine),
            'registered_alloc_bytes': sum(extent[s] - s for s in mine), 'registered_functions': len(owner),
            'open_functions': len(open_), 'bands': table}


def main(argv):
    listed = {int(r['start'], 16): int(r['end'], 16) for r in csv.DictReader((PACKET / 'allocated.tsv').open(), delimiter='\t')}
    owner, extent, held, open_ = run()
    if any(extent.get(s) != e for s, e in listed.items()):
        raise ValueError('allocated.tsv has a range that is not an unwind range')
    result = report(owner, extent, held, open_, listed)
    print(json.dumps(result, indent=1))
    if '--write' in argv:
        (PACKET / 'snapshot.json').write_text(json.dumps(result, indent=1) + '\n')
        with (PACKET / 'candidates.tsv').open('w') as out:
            out.write('start\tend\tallocated\tcosine\tnearest_owner\tnearest_start\tnearest_id\n')
            for s, v, t in open_:
                if s in listed or (t is not None and owner[t][0] == 'rust-alloc'):
                    out.write('\t'.join([hex(s), hex(extent[s]), 'yes' if s in listed else 'no', format(v, '.4f')] + ([owner[t][0], hex(t), owner[t][1]] if t else ['', '', ''])) + '\n')


if __name__ == '__main__':
    main(sys.argv[1:])
