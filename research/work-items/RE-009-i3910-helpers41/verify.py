#!/usr/bin/env python3
"""Replay helpers41 and optionally propose exact replacements without editing the registry."""
import argparse
from collections import Counter
import csv
from common import (ALL, DEBUG, DEALLOC, DIGEST, HERE, LIST, NUM, PILOT, PREFIX, SHUT, Path,
                    base_inputs, canonical, cs, dests, digest_target, field_map, json, place,
                    reference, require, section, sha, signature, u, zeroed)
from predict import predict
from byte_progress import compare

PROJECTION = 'f060bd3869b890babd25e4e6250e169fd325ffd6e62407f985ccf279d3d4ae8c'


def prior(a, current, truth, code, fields):
    records = []
    chosen = False
    while current:
        if 'start' in current:
            require(current['start'] == a and current['end'] == a+len(truth) and
                    current['target_body_sha256'] == sha(truth), ('prior extent', hex(a)))
        else:
            require(a == NUM and len(records) == 1 and
                    set(current) == {'source','relocations','evidence'}, 'embedded reference')
        linked = section(current['source'], len(code))
        rel = reference(current['relocations'])
        require(all(signature(r) in fields and r.get('width', 4) == 4 for r in rel),
                'prior relocation changed')
        comp = compare(linked, truth, rel)
        rejected = a == LIST and len(records) == 1
        require(comp['relocation_qualified'] != rejected, ('prior comparison', hex(a)))
        if not rejected and linked == code:
            require(fields == [signature(x) for x in rel], 'compiler chain')
            chosen = True
        records.append(dict(path=current['source']['path'], digest=sha(linked), rejected=rejected,
                            masks=[r['offset'] for r in rel], comparison=comp))
        current = reference(current.get('prior_candidate', {}))
    require(chosen, 'missing unlinked candidate')
    return records


def caller_checks(i):
    counts = Counter()
    sites = Counter()
    seen = set()
    with (HERE/'callers.tsv').open() as f:
        for row in csv.DictReader(f, delimiter='\t'):
            parent, pc, at, addr, target = [int(row[k],16) for k in ('start','pc','field','address','target')]
            n = 5 if row['mode'] == 'branch' else 6
            require(row['destination'] == '.text' and pc not in seen and target in ALL and
                    parent not in ALL and parent <= pc and pc+n <= i.fdes[parent]['end'] and
                    at == pc+n-4, 'incoming extent')
            if n == 5:
                require(row['slot'] == row['binding'] == '-' and addr == target, 'direct call')
            else:
                require(row['mode'] == 'rip' and row['binding'] == 'RELATIVE' and
                        int(row['slot'],16) == addr and i.slots[addr] == hex(target), 'indirect call')
            raw = i.body(parent, i.fdes[parent]['end']-parent)
            dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
            require(any(v == pc and size == n and m == row['instruction']
                        for v, size, m, _ in dis.disasm_lite(raw, parent)) and
                    field_map(i.body(pc, n), pc)[n-4] == (addr, pc, row['instruction']), 'caller operand')
            counts[row['lane']] += 1
            sites[hex(target)] += 1
            seen.add(pc)
    with (HERE/'slots.tsv').open() as f:
        for row in csv.DictReader(f, delimiter='\t'):
            obj, slot, target = [int(row[k],16) for k in ('object','slot','target')]
            require(row['lane'] == 'dependency' and row['depth'] == '0' and row['relocation'] == '8'
                    and row['section'] == '.text' and i.slots[slot] == hex(target) and slot not in seen
                    and slot-obj == {DEBUG[0]:24, DEBUG[1]:24, DEALLOC:16, SHUT:48}[target],
                    'incoming slot')
            seen.add(slot)
            counts['slot'] += 1
            sites[hex(target)] += 1
    require(counts == {'storage':9, 'dependency':10, 'slot':4} and set(sites) == set(map(hex,ALL)),
            'caller totals')
    return dict(sites=sites, counts=counts)


def alternatives(a, plan):
    return [(record['offsets'], record['choice']) for record in plan['records'][hex(a)]['alternatives']]


def pilot_trial(a, body, dest, actual, fields, chain):
    if a != LIST:
        return body
    prior = json.loads((HERE/'inputs.json').read_bytes())[hex(a)]['rejected']
    require([signature(x) for x in reference(prior['fields'])] == fields, 'negative input fields')
    old = section(prior['source'],len(body))
    require(sha(old) == chain[1]['digest'], 'older candidate lineage')
    trial = place(a, old, fields, dest)
    result = compare(trial, actual, [])
    require(result['raw_equal_bytes'] == 227 and dests(trial, a, dest) == dest and
            all(trial[k:k+4] == actual[k:k+4] for k in dest), 'rejected list score')
    return trial


def controls(a, body, dest, truth, code, fields, chain, plan, frame_raw, table):
    def reject_alt(candidate):
        result = compare(candidate, truth, [])
        require(not result['relocation_qualified'], 'unmasked alternative accepted')
        return result['raw_equal_bytes']

    # Disjoint peer copies and layout-specific losers use genuine symbol
    # placements at this root's own PC, never the peer's raw displacement.
    rejected = []
    for peer, values in plan['records'][hex(a)]['peers'].items():
        choices = {int(k): x for k, x in values.items()}
        if choices != dest:
            raw = reject_alt(place(a, code, fields, choices))
            rejected.append(dict(peer=peer, raw_equal_bytes=raw))
    for keys, new in alternatives(a, plan):
        if any(dest[k] != new for k in keys):
            trial = dict(dest)
            for k in keys:
                trial[k] = new
            raw = reject_alt(place(a, code, fields, trial))
            rejected.append(dict(offsets=keys, choice=new, raw_equal_bytes=raw))
    require(rejected, 'no incorrect peer or role control')
    old = [dict(offset=k, kind=t, addend=ad) for k, t, ad in fields if k in chain[0]['masks']]
    for k, _, _ in fields:
        for bit in range(32):
            alt = bytearray(body)
            alt[k+bit//8] ^= 1 << (bit%8)
            require(reject_alt(alt) == len(body)-1 and
                    compare(alt, truth, old)['relocation_qualified'] == (k in chain[0]['masks']),
                    'former field control')
    for j in range(len(body)):
        alt = bytearray(body)
        alt[j] ^= 1
        require(reject_alt(alt) == len(body)-1, 'text mutation')
    for blob in (frame_raw, table or b''):
        for j in range(len(blob)):
            alt = bytearray(blob)
            alt[j] ^= 1
            require(sha(alt) != sha(blob), 'metadata mutation')
    return dict(alternatives=rejected, text_low_bits=len(body), field_bits=32*len(fields),
                formerly_masked_bits=len(old)*32, unwind_low_bits=len(frame_raw)+len(table or b''))


def comparison(outputs, plan):
    inputs = base_inputs()
    require(inputs == base_inputs(archived=True), 'old and new compiler fields')
    previous = json.loads((HERE/'previous.json').read_bytes())
    require(list(previous) == list(map(hex, inputs)), 'previous scope')
    i = u.Image(digest_target(), u.TARGET_NAMES)
    call_checks = caller_checks(i)
    records = []
    raw = bytearray()
    checks = {}
    replay = []
    initial_total = initial_success = 0
    for a, (code, fields) in inputs.items():
        row = previous[hex(a)]['row']
        body, dest, (fr, encoded) = outputs[a]
        n = len(code)
        actual = i.body(a, n)
        actual_fde = i.frame(a)
        known = plan['records'][hex(a)]['unwind']
        chain = prior(a, row, actual, code, fields)
        truth = compare(body, actual, [])
        require(truth['raw_equal'] and not truth['relocation_bytes'] and
                zeroed(body, dest) == code and dests(actual, a, dest) == dest, 'text match')
        require(actual_fde['range'] == n and not u.differences(fr, actual_fde) and
                i._record_bytes(actual_fde['fde']) == encoded and
                all(known[k] == actual_fde[w] for k,w in
                    [('fde', 'fde'), ('lsda','lsda_va'), ('cie','cie_va')]), 'unwind match')
        if known['lsda']:
            off = i._offset('.gcc_except_table', known['lsda'])
            require(i.data[off:off+len(fr['lsda'])] == fr['lsda'], 'raw LSDA')
            if known['following_tables']:
                wrong = i._offset('.gcc_except_table', known['following_tables'][0]['start'])
                require(i.data[wrong:wrong+len(fr['lsda'])] != fr['lsda'], 'other LSDA candidate')
        controls_row = controls(a, body, dest, actual, code, fields, chain, plan, encoded, fr['lsda'])
        trial = pilot_trial(a, body, dest, actual, fields, chain)
        initial = compare(trial, actual, [])
        initial_total += initial['raw_equal_bytes']
        initial_success += initial['raw_equal']
        if a == LIST:
            controls_row['prior_layout'] = initial
        checks[hex(a)] = controls_row
        rec = dict(id=row['id'], dependency=row['dependency'], start=a, end=a+n, length=n,
                   source_offset=len(raw), source_body_sha256=sha(body), target_body_sha256=sha(actual),
                   relocations=[], comparison=truth, previous=chain, unwind=known,
                   exception_sites=actual_fde['sites'],
                   fields=[dict(offset=k, kind=t, addend=ad, predicted=dest[k],
                                observed=dests(actual, a, [k])[k], source=code[k:k+4].hex(),
                                encoded=body[k:k+4].hex(), former_mask=k in chain[0]['masks'])
                           for k, t, ad in fields])
        records.append(rec)
        raw.extend(body)
        old = chain[0]['comparison']['raw_equal_bytes']
        missed = [k for k in dest if trial[k:k+4] != actual[k:k+4]]
        replay.append(f'{hex(a)} {n} {old} {initial["raw_equal_bytes"]} {missed}')
        print(hex(a), old, '->', n, 'offset', rec['source_offset'], 'fields', len(fields),
              'former masks', len(chain[0]['masks']), 'FDE', len(encoded), 'LSDA', len(fr['lsda'] or b''))
    totals = dict(length=len(raw), before=sum(r['previous'][0]['comparison']['raw_equal_bytes'] for r in records),
                  after=sum(r['comparison']['raw_equal_bytes'] for r in records),
                  old_masks=sum(len(r['previous'][0]['masks']) for r in records),
                  fdes=sum(r['unwind']['length'] for r in records),
                  lsdas=sum(r['unwind']['lsda_length'] for r in records),
                  lsda_count=sum(bool(r['unwind']['lsda_length']) for r in records),
                  fields=sum(len(r['fields']) for r in records))
    require([totals[k] for k in ('length','before','after','old_masks','fields','lsda_count')] ==
            [3207, 2973, 3207, 64, 66, 7], 'totals')
    require((initial_total, initial_success) == (3193, 15), 'initial pilot totals')
    replay.append(f'pilot {PILOT} {len(raw)} {totals["before"]} {initial_total} {initial_success}')
    require(('\n'.join(replay)+'\n').encode() == (HERE/'pilot.log').read_bytes(), 'initial comparison')
    stats = {k: sum(x[k] for x in checks.values()) for k in
             ('text_low_bits','field_bits','formerly_masked_bits','unwind_low_bits')}
    stats['wrong_placements'] = sum(len(x['alternatives']) for x in checks.values())
    print('PASS raw, masked, CFI, LSDA', totals)
    print('PASS independent callers', dict(call_checks['counts']))
    print('PASS rejection controls', stats)
    result = dict(target_sha256=DIGEST, projection_sha256=PROJECTION, totals=totals,
                  placed_sha256=sha(raw), previous_sha256=sha((HERE/'previous.json').read_bytes()),
                  callers=call_checks, records=records)
    return previous, result, bytes(raw), dict(totals=stats, records=checks)


def propose(path, old, result, files):
    windows = []
    for rec in result['records']:
        entry = old[hex(rec['start'])]['row']
        require(entry['start'] == rec['start'] and entry['end'] == rec['end'] and
                entry['id'] == rec['id'] and entry['target'] == 'node115' and
                entry['component'] == 'foundation' and entry['dependency'] == rec['dependency'] and
                rec['source_body_sha256'] == entry['target_body_sha256'], 'row identity')
        source = dict(path=PREFIX+'placed.bin', encoding='binary', offset=rec['source_offset'],
                      length=rec['length'], body_sha256=rec['source_body_sha256'])
        row = dict(entry, source=source, evidence=PREFIX+'comparison.json', prior_candidate=entry,
                   source_kind='Rust 1.95.0 post-ThinLTO section placed using disjoint references',
                   boundary_basis='Full Linux #115 FDE and Rust STT_FUNC. All sixteen bodies withheld. '
                                  'Compiler CFI and exception tables agree after placement.')
        del row['relocations']
        windows.append(row)
    pins = {PREFIX+n: sha(b) for n, b in files.items()}
    for n in ('previous.json', 'inputs.json', 'objects.json', 'pilot.json', 'callers.tsv', 'slots.tsv'):
        pins[PREFIX+n] = sha((HERE/n).read_bytes())
    data = canonical(dict(windows=windows, data_windows=[], evidence_sha256=pins))
    path.write_bytes(data)
    print('PASS proposal', len(windows), sha(data))


def main():
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument('--export', type=Path, help='write replayed outputs to a scratch directory')
    ap.add_argument('--propose', type=Path, help='emit private sidecar, never an inventory edit')
    args = ap.parse_args()
    for fill in (0, 0xcc):
        plan, produced, pilot = predict(fill)
        require(sha(plan) == PROJECTION and sha(pilot) == PILOT, 'pre-reveal pin')
        print('PASS all 16 withheld', hex(fill), 'pilot', PILOT, 'witnesses', PROJECTION)
        if not fill:
            reference_plan, reference_outputs = plan, produced
        else:
            require(reference_plan == plan and reference_outputs == produced, 'fill influenced placement')
    require((HERE/'pilot.json').read_bytes() == pilot, 'pilot bytes')
    for record in (HERE/'INPUTS.sha256').read_text().splitlines():
        digest, relative = record.split('  ', 1)
        require(sha(Path(relative).read_bytes()) == digest, relative)
    print('PASS external inputs', sha((HERE/'INPUTS.sha256').read_bytes()))
    old, result, raw, controls = comparison(produced, json.loads(plan))
    files = {'prediction.json': plan, 'comparison.json': canonical(result),
             'controls.json': canonical(controls), 'placed.bin': raw}
    if args.export:
        args.export.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        if args.export:
            (args.export/name).write_bytes(data)
        else:
            require((HERE/name).read_bytes() == data, name+' differs')
        print('EXPORT' if args.export else 'PASS', name, sha(data))
    if args.propose:
        propose(args.propose, old, result, files)


if __name__ == '__main__':
    main()
