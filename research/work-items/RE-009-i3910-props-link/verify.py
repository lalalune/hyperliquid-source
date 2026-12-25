#!/usr/bin/env python3
"""Freeze predictions before opening the comparison image or previous placements."""
from collections import Counter
import json
from pathlib import Path
import sys

from image import DIGEST, GROUP, check, one, sha
from predict import (HERE, OBJECTS, WITNESSES, dump, files, load, only_unused,
                     predict, resolve_sorter)
from extract import SOURCE, SOURCE_HASH, uw

WAVE = Path('research/work-items/RE-009-i3910-storage-relocations-wave4')
INPUTS = '6411fdcfa3a1e0892e3c4fe821a032c7310d1f2887d47844ef772a7da0186759'
PRIOR = '92a73cfbcf53b0751d55b49ac8f9ef9ace0a1473e70b3e8c2aa04caa97dbc1d1'
COMPARISON = 'ac7d4fa73f643e0b777c4bc2062fe5e084b877078555c25dde07ba49356afd04'


def flipped(body, off):
    return body[:off] + bytes([body[off] ^ 1]) + body[off+1:]


def reject(action):
    try:
        action()
    except ValueError:
        return
    raise ValueError('negative control accepted')


def strict(a, b):
    check(a == b, 'raw mismatch')


def raw(a, b):
    return sum(x == y for x, y in zip(a, b, strict=True))


def run():
    img, bodies, blocks, trace = predict()
    frozen = files(bodies, blocks, trace)
    output = Path(sys.argv[1]) if len(sys.argv) == 2 else HERE
    for name, data in frozen.items():
        strict((output/name).read_bytes(), data)
        print('frozen', name, len(data), sha(data))
    control = Counter()
    for va in GROUP:
        reject(lambda: img.at(va, 1))
        reject(lambda: img.at(img.starts[va], 1, '.eh_frame'))
        control['masked_range_read'] += 2

    obj = load(HERE/'objects.json', OBJECTS)
    funcs = obj['functions']
    # The ambiguity checks remove the distinguishing disjoint evidence.
    for k, vs in {**trace['text_candidates'], **trace['data_candidates']}.items():
        if len(vs) > 1 and sum(trace['outside_reference_counts'][hex(v)] == 0 for v in vs) == 1:
            reject(lambda: only_unused(vs, dict.fromkeys(vs, [])))
            reject(lambda: only_unused(vs, dict.fromkeys(vs, [1])))
            control['ambiguous_or_no_unused_copy'] += 2
    sorter = one(k for k in trace['text_candidates'] if 'driftsort_main' in funcs[k]['symbol'])
    edge = one(f for f in funcs[sorter]['fields'] if f['offset'] == trace['sorter_cleanup_offset'])
    wrong = set(trace['text_candidates'][edge['section']]) - {trace['assignments'][edge['section']]}
    reject(lambda: resolve_sorter(img, trace['text_candidates'][sorter], edge, wrong))
    control['missing_sort_cleanup'] += 1
    # Prior addresses, comparison bytes, FDEs and LSDAs enter only after the
    # complete 7,908 + 832 byte prediction has been checked against disk.
    original = SOURCE.read_bytes()
    check(sha(original) == SOURCE_HASH, 'unlinked input')
    unlinked = bytes.fromhex(original.decode())
    inp = load(WAVE/'inputs.json', INPUTS)
    witnesses = load(HERE/'witnesses.json', WITNESSES)
    check(all(w in inp['witnesses'] and w['witness_start'] not in GROUP for w in witnesses),
          'disjoint witness rows')
    old = load(WAVE/'comparison.json', COMPARISON)
    before = (WAVE/'placed.bin').read_bytes()
    check(sha(before) == PRIOR, 'prior placed bytes')
    target = uw.load_target()
    rows = []
    offset = 0
    for va, placed in bodies.items():
        n = len(placed)
        q = one(r for r in old['records'] if r['start'] == va)
        comp = funcs[obj['roots'][hex(va)]]
        src = bytes.fromhex(comp['text'])
        initial = q['prior_source_offset']
        past = before[q['source_offset']:q['source_offset']+n]
        check(src == unlinked[initial:initial+n] and sha(src) == q['prior_source_body_sha256']
              and sha(past) == q['source_body_sha256'], 'compiler or prior drift')
        real = target.body(va, n)
        check(q['size'] == n and sha(real) == q['target_body_sha256'], 'target range')
        all_fields = [(f['offset'], 4) for f in comp['fields']]
        pending = [(f['offset'], 4) for f in q['relocations']]
        check(sorted(o for o, _ in all_fields) ==
              sorted(f['offset'] for f in q['relocations'] + q['placed']), 'compiler field inventory')
        check(uw.same_code(src, all_fields, real) and uw.same_code(past, pending, real), 'masked mismatch')
        strict(placed, real)
        # Each displacement flip would survive the original mask. No flip
        # survives the unmasked placement, including all previously open sites.
        for off, _ in all_fields:
            bad = flipped(placed, off)
            check(uw.same_code(bad, all_fields, real), 'mutation missed compiler mask')
            reject(lambda: strict(bad, real))
            control['single_relocation_flip'] += 1
        check(not uw.same_code(flipped(placed, 0), all_fields, real), 'opcode mutation accepted')
        control['opcode_flip'] += 1
        cf = {k: bytes.fromhex(v) if k in ('cie', 'cfa', 'lsda') else tuple(v) if k == 'types'
              else v for k, v in comp['unwind'].items()}
        actual = target.frame(va)
        result = uw.cause(cf, actual)
        check(result in ('equal', 'padding') and actual['range'] == n and
              uw.trimmed(cf['cfa']) == uw.trimmed(actual['cfa']), 'unwind disagreement')
        check(raw(src, real) == q['raw_equal_bytes_before'] and
              raw(past, real) == q['raw_equal_bytes_after'], 'prior raw accounting')
        row = dict(id=q['id'], start=va, end=va+n, size=n, source_offset=offset,
                   source_body_sha256=sha(placed), target_body_sha256=sha(real),
                   compiler_section=obj['roots'][hex(va)], source_unwind=result,
                   compiler_raw=raw(src, real), prior_raw=raw(past, real), placed_raw=raw(placed, real),
                   compiler_fields=len(all_fields), prior_pending_fields=len(pending),
                   compiler_masked_equal=n-4*len(all_fields), prior_masked_equal=n-4*len(pending),
                   placed_masked_equal=n, raw_equal=True, relocations=[])
        print(hex(va), 'raw', row['compiler_raw'], row['prior_raw'], row['placed_raw'], '/', n,
              'fields', len(all_fields), len(pending), 0, 'compiler CFI', result)
        rows.append(row)
        offset += n

    offset = 0
    unwind = []
    for va, (owner, section, block) in sorted(blocks.items()):
        start = target._offset(section, va)
        actual = target.data[start:start+len(block)]
        strict(block, actual)
        reject(lambda: strict(flipped(block, 17 if section == '.eh_frame' else 0), actual))
        control['unwind_flip'] += 1
        unwind.append(dict(address=va, section=section, size=len(block), source_offset=offset,
                           owner=owner, body_sha256=sha(block), raw_equal=True))
        offset += len(block)
        print(hex(va), section, hex(owner), len(block), 'raw equal')
    names = ('size', 'compiler_raw', 'prior_raw', 'placed_raw', 'compiler_fields',
             'prior_pending_fields', 'compiler_masked_equal', 'prior_masked_equal', 'placed_masked_equal')
    totals = {k: sum(row[k] for row in rows) for k in names}
    check((totals['size'], totals['compiler_raw'], totals['prior_raw'], totals['placed_raw'],
           totals['compiler_fields'], totals['prior_pending_fields'], offset) ==
          (7908, 7501, 7761, 7908, 111, 46, 832), 'unexpected totals')
    print('totals', totals)
    print('rejected controls', dict(control))
    records = dict(target_sha256=DIGEST, prediction_sha256=sha(frozen['prediction.json']),
                   compiler_input_sha256=OBJECTS, prior_sha256=PRIOR, totals=totals, records=rows,
                   unwind=unwind, rejected_controls=control)
    result = dump(records)
    if len(sys.argv) == 2:
        (output/'records.json').write_bytes(result)
    else:
        strict((HERE/'records.json').read_bytes(), result)
    print('records.json', sha(result))


if __name__ == '__main__':
    run()
