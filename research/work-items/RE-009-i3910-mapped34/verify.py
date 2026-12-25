#!/usr/bin/env python3
"""Open the original #115 bytes only after the prediction files have been frozen."""
from collections import Counter
import json
from pathlib import Path
import struct
import sys

from blind import PACKET, WINDOWS, DIGEST, uc, digest, require
from lookup import relocs, source, compare
from predict import form


def controls(target, old, raw, linked, fields, assignment):
    out, start, size = Counter(), old['start'], len(raw)
    body = target.body(start, size)
    for i in range(size):
        bad = bytearray(linked)
        bad[i] ^= 1
        require(not compare(bad, body, [])['raw_equal'], 'one-bit mutation accepted')
        out['bit_flips'] += 1
    for shift in (-1, 1):
        require(not compare(linked, target.body(start+shift,size), [])['raw_equal'], 'shift accepted')
        out['shifted_bodies'] += 1
    try:
        compare(linked[:-1], body, [])
    except ValueError:
        out['truncated_bodies'] += 1
    else:
        raise ValueError('truncation accepted')
    reverted = bytearray(linked)
    for r in fields:
        offset, role, dest = r['offset'], r['role'], r['destination']
        reverted[offset:offset+4] = bytes(4)
        for control, diffs in [('omitted_fields', [0]), ('shifted_fields', [r['displacement']+1]),
                               ('wrong_candidates', [r['displacement']+q-dest for q in assignment[role]['alternatives']])]:
            for disp in diffs:
                changed = bytearray(linked)
                struct.pack_into('<i', changed, offset, disp)
                require(not compare(changed, body, [])['raw_equal'], 'wrong reference accepted')
                require(compare(changed, body, fields)['relocation_qualified'], 'corruption outside tested field')
                out[control] += 1
    require(reverted == raw, 'zeroing did not recover the compiler bytes')
    if start in list(WINDOWS)[:2]:
        other = next(v for v in list(WINDOWS)[:2] if v != start)
        require(not compare(raw, target.body(other,size), fields)['relocation_qualified'], 'other state accepted')
        out['swapped_states'] += 1
    return out


def verify(cc, zero):
    def same(name):
        data = (cc/name).read_bytes()
        require(data == (zero/name).read_bytes(), 'filler dependence in ' + name)
        return data
    predicted, data = same('predictions.json'), same('placed.bin')
    plan, compiled = json.loads(predicted), (PACKET/'compiler.json').read_bytes()
    builds = json.loads(compiled)
    require(plan['target_sha256'] == DIGEST and plan['compiler_sha256'] == digest(compiled), 'wrong provenance')
    require(form(builds, plan['assignments']) == (plan['windows'], data), 'not computed from compiler RELA')
    require(plan['placed_sha256'] == digest(data), 'bad placement digest')
    prior = json.loads((PACKET/'prior.json').read_bytes())
    roots = [r for b in builds for r in b['roots']]
    print('RE-009 #3910 Linux x86-64 node #115', DIGEST)
    print('identical 0xcc / 0x00 predictions', digest(predicted), 'code', digest(data))
    blob = Path(uc.TARGET).read_bytes()
    require(digest(blob) == DIGEST, 'wrong node')
    target = uc.Image(blob, uc.TARGET_NAMES)
    counts, totals, rows = Counter(), Counter(), []
    for old, root, w in zip(prior, roots, plan['windows'], strict=True):
        a, n = w['start'], w['length']
        require(a == old['start'] == root['start'] and old['target'] == 'node115', 'wrong prior')
        require(a+n == old['end'] == target.fdes[a]['end'] and n == WINDOWS[a], 'FDE boundary')
        raw = source(old['source'], n)
        require(raw == bytes.fromhex(root['code']), 'prior compiler body')
        fields = w['fields']
        historical = relocs(old['relocations'])
        require([(e['offset'],e.get('kind',e.get('type')),e.get('width',4),e['addend']) for e in historical] ==
                [(e['offset'],e['kind'],e['width'],e['addend']) for e in fields], 'changes to prior RELA')
        dest = target.body(a,n)
        linked = data[w['source_offset']:w['source_offset']+n]
        require(digest(dest) == old['target_body_sha256'] and digest(linked) == w['placed_sha256'], 'stale hash')
        before, after = compare(raw,dest,fields), compare(linked,dest,[])
        require(before['relocation_qualified'] and after['raw_equal'], 'unresolved code differences')
        require(all(a+r['offset']+4+struct.unpack_from('<i',dest,r['offset'])[0] == r['destination'] for r in fields),
                'linked operand mismatch')
        frame = json.loads(json.dumps(target.frame(a), default=bytes.hex))
        require(all(root['frame'][k] == frame[k] for k in (*uc.FIELDS,'sites','filters')), 'unwind mismatch')
        c = controls(target, old, raw, linked, fields, plan['assignments'])
        counts.update(c)
        guesses = [r['offset'] for r in fields if plan['assignments'][r['role']]['infer_copy']]
        totals.update(dict(windows=1, bytes=n, raw=before['raw_equal_bytes'], outside=before['non_relocation_bytes'],
                           placed=after['raw_equal_bytes'], fields=len(fields), copy_inferences=len(guesses),
                           lsda_bytes=len(frame['lsda'] or '')//2))
        rows.append(dict(id=old['id'],component=old['component'],start=a,end=a+n,before=before,after=after,
                         source_offset=w['source_offset'], raw_sha256=digest(raw), placed_sha256=digest(linked),
                         target_body_sha256=digest(dest), inferred_copy_offsets=guesses, controls=c, frame=frame))
        print(f'{a:#x} {old["component"]} {n} B', 'before', before['raw_equal_bytes'], 'outside',
              before['equal_non_relocation_bytes'], 'after', after['raw_equal_bytes'], 'fields', len(fields),
              'inferred copies', len(guesses), 'FDE', hex(frame['fde']), 'CFI', len(frame['cfa'])//2,
              'LSDA', len(frame['lsda'] or '')//2, 'equal', digest(linked))
    require(sum(x['length'] for x in plan['windows']) == len(data), 'unused output')
    print('totals',dict(sorted(totals.items())))
    print('controls rejected',dict(sorted(counts.items())))
    return dict(target_sha256=DIGEST, predictions_sha256=digest(predicted), placed_sha256=digest(data),
                controls=counts, totals=totals, records=rows), prior


def report(output, cc, zero):
    out = Path(output)
    out.mkdir(parents=True,exist_ok=True)
    info, old = verify(Path(cc), Path(zero))
    base = Path('research/work-items')/PACKET.name
    proposal = []
    for row, r in zip(old, info['records'],strict=True):
        new = row.copy()
        new.pop('relocations')
        new.update(source=dict(path=str(base/'placed.bin'), encoding='binary', offset=r['source_offset'],
                               length=row['end']-row['start'], body_sha256=r['placed_sha256']),
                   evidence=str(base/'records.json'), prior_candidate=row,
                   source_kind=row['source_kind'] + ' with Rust object fields placed from disjoint #115 evidence')
        proposal.append(new)
    for name, obj in [('records.json', info), ('replacements.json', dict(windows=proposal))]:
        text = json.dumps(obj,indent=2)+'\n'
        (out/name).write_text(text)
        print(name, digest(text.encode()))


if __name__ == '__main__':
    report(*sys.argv[1:])
