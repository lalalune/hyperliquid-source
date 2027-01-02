#!/usr/bin/env python3
"""Replay sys40, compare with Linux #115, optionally emit a private integration proposal."""
import argparse
import csv
from collections import Counter
import struct
from common import (ALL, COMMAND, DEBUG, DIGEST, HERE, ITER, LAZY, MAPS, ONCE, PILOT, PREFIX,
                    Path, SPLIT, WRITER, base_inputs, canonical, cs, dests, digest_target,
                    field_map, json, place, reference, require, section, sha, signature, u, zeroed)
from predict import predict
from byte_progress import compare

PROJECTION = 'dbe5e8c975942d43ba2f47488c64e0a596e96e8664f4150891424f748ea83c32'


def prior(a, current, truth, code, fields):
    result = []
    while current:
        require(current['start'] == a and current['end'] == a+len(truth) and
                current['target_body_sha256'] == sha(truth), ('prior extent', hex(a)))
        linked = section(current['source'], len(code))
        rel = reference(current['relocations'])
        require(all(signature(r) in fields and r.get('width', 4) == 4 for r in rel),
                'prior relocation changed')
        comp = compare(linked, truth, rel)
        require(comp['relocation_qualified'], ('prior comparison', hex(a)))
        result.append(dict(path=current['source']['path'], digest=sha(linked),
                           masks=[r['offset'] for r in rel], comparison=comp))
        current = reference(current.get('prior_candidate', {}))
    require(code == linked and fields == [signature(x) for x in rel], 'compiler chain')
    return result


def caller_checks(i):
    counts = Counter()
    sites = Counter()
    seen = set()
    with (HERE/'callers.tsv').open() as f:
        for row in csv.DictReader(f, delimiter='\t'):
            parent, pc, at, addr, target = [int(row[k], 16) for k in ('start','pc','field','address','target')]
            require(row['mode'] == 'branch' and row['destination'] == '.text' and
                    row['slot'] == row['binding'] == '-' and pc not in seen and
                    at == pc+1 and target == addr and target in ALL and parent not in ALL and
                    parent <= pc and pc+5 <= i.fdes[parent]['end'], 'caller ledger')
            raw = i.body(parent, i.fdes[parent]['end']-parent)
            dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
            require(any(v == pc and n == 5 and m == row['instruction']
                        for v, n, m, _ in dis.disasm_lite(raw, parent)) and
                    field_map(i.body(pc, 5), pc)[1] == (target, pc, row['instruction']),
                    'branch instruction')
            counts[row['lane']] += 1
            sites[hex(target)] += 1
            seen.add(pc)
    with (HERE/'slots.tsv').open() as f:
        for row in csv.DictReader(f, delimiter='\t'):
            obj, slot, target = [int(row[k], 16) for k in ('object', 'slot', 'target')]
            require(row['lane'] == 'storage' and row['depth'] == '0' and row['relocation'] == '8'
                    and i.slots[slot] == hex(target) and target in ONCE and slot-obj in (24, 32)
                    and slot not in seen and obj in [x[0] for x in field_map(
                        i.body(0x16929b0, i.fdes[0x16929b0]['end']-0x16929b0), 0x16929b0).values()],
                    'Once slot')
            seen.add(slot)
            counts['slot'] += 1
            sites[hex(target)] += 1
    require(counts == {'storage': 7, 'dependency': 24, 'slot': 2} and set(sites) == set(map(hex, ALL)),
            'caller totals')
    return dict(sites=sites, counts=counts)


def numeric37(plan, truth, body):
    # Check earlier disclosures only after predictions were committed.
    p = Path('research/work-items/RE-009-i3910-numeric37')
    previous = json.loads((p/'prediction.json').read_bytes())['command']
    leaked = json.loads((p/'controls.json').read_bytes())['subjects'][hex(COMMAND)]['wrapper_reveal_only']
    own = plan['witnesses']['command_choice']
    require(own['candidates'] == previous['wrapper_candidates'] and
            len(previous['locality_failures']) == 3, 'numeric37 provenance')
    failures = []
    for p, drain, w, rejected in previous['locality_failures']:
        cases = [q for q in own['disjoint_trials'] if q['parent'] == p and
                 q['observed'] == w and q['drain'] == drain]
        require(len(rejected) == 1 and rejected[0] != w and cases and
                all(x['between'] == rejected and w in x['cfi'] for x in cases), 'missing negative')
        failures.append(dict(parent=p, observed=w, failed_between=rejected, cfi=cases[0]['cfi']))
    results = {}
    for w in own['candidates']:
        alt = bytearray(body)
        struct.pack_into('<i', alt, 580, w-COMMAND-584)
        results[hex(w)] = compare(alt, truth, [])['raw_equal_bytes']
    require(results == leaked, 'numeric37 earlier reveal changed')
    return dict(disclosed_scores=results, failed_rule=failures)


def alternatives(a, plan):
    witnesses = plan['witnesses']
    if a == COMMAND:
        return [([580], w) for w in witnesses['command_choice']['candidates']]
    if a == WRITER:
        return [([156, 335], witnesses['error_choice']['nearest_function'])]
    if a in MAPS:
        return [([105, 178], witnesses[hex(a)]['conflicting_offset'])]
    if a in LAZY:
        return [([78, 126, 238, 270], w) for w in witnesses['frame']['group']]
    if a in SPLIT:
        return [([475], x) for x in witnesses['constants']['split']['copies']]
    if a in ONCE:
        return [([86], x) for x in witnesses['constants']['once']['copies']]
    if a == DEBUG:
        return [([113, 226], p) for p in witnesses['fmt_u32']['group']]
    return []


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
    previous = json.loads((HERE/'previous.json').read_bytes())
    require(list(previous) == list(map(hex, inputs)), 'previous scope')
    i = u.Image(digest_target(), u.TARGET_NAMES)
    call_checks = caller_checks(i)
    records = []
    raw = bytearray()
    checks = {}
    replay = []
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
            if known['preceding_table']:
                wrong = i._offset('.gcc_except_table', known['preceding_table']['start'])
                require(i.data[wrong:wrong+len(fr['lsda'])] != fr['lsda'], 'left LSDA candidate')
        controls_row = controls(a, body, dest, actual, code, fields, chain, plan, encoded, fr['lsda'])
        if a == COMMAND:
            controls_row['numeric37'] = numeric37(plan, actual, body)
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
        replay.append(f'{hex(a)} {n} {old} {truth["raw_equal_bytes"]} {truth["raw_difference_offsets"]}')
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
            [5947, 5811, 5947, 39, 127, 8], 'totals')
    replay.append(f'pilot {PILOT} {len(raw)} {totals["before"]} {totals["after"]}')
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
                   boundary_basis='Full Linux #115 FDE and Rust STT_FUNC. All fifteen bodies withheld. '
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
        print('PASS all 15 withheld', hex(fill), 'pilot', PILOT, 'witnesses', PROJECTION)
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
