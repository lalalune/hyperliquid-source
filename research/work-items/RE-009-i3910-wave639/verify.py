#!/usr/bin/env python3
"""Replay eight external Storage references with complete root bodies hidden."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
from struct import pack_into
import sys

import capstone as cs

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ap = ArgumentParser(description=__doc__, allow_abbrev=False)
ap.add_argument('--root', type=Path, default=HERE.parents[2])
ap.add_argument('--export', type=Path, help='write a fresh comparison to another directory')
ap.add_argument('--propose', type=Path, help='write replacements without modifying any registries')
args = ap.parse_args()
root = args.root.resolve()
sys.path.insert(0, str(root/'tools'))
import unwind_compare_115 as u
from byte_progress import compare
from inputs import (NODE, ROOTS, UINT, FIXED, DROP, VEC, VISITOR, LOG, OPT, WRITE, ITEMS,
                    canonical, compiler, frame, sha)
from predict import Search
from refine import MASKED, refine, standard_array
from unwind_compare_115 import require

FIRST = '9260bfa198e3627c367186aa29ae4413ad86afa8201b17e987ae2ea091f45734'
SECOND = 'dea298d98031e062490af7f5ed966c7c5ec66c0cf392c3ac7e7ac0e4677516c3'
STUB = ITEMS + '/RE-009-i3910-wave639/'
LEDGER = ITEMS + '/RE-009-i3910-storage-integration/'


def check_file(name, data):
    if args.export:
        args.export.mkdir(exist_ok=True, parents=True)
        (args.export/name).write_bytes(data)
    else:
        require((HERE/name).read_bytes() == data, 'changed '+name)
    print('EXPORT' if args.export else 'PASS', name, sha(data))


def reject(tag, expected, fn):
    try:
        fn()
    except ValueError as exc:
        require(str(exc).startswith(expected), f'wrong error {tag}: {exc}')
        print('REJECT', tag, '-', exc)
        return
    raise ValueError('accepted '+tag)


def controls(s, plan, revised):
    s.notes = defaultdict(dict)
    slot = int(plan['task']['base'], 16)+40
    before = s.rel.pop(slot)
    reject('missing slot', 'task vtable link', s.task)
    s.rel[slot] = before
    require(s.task()[43] == int(plan['task']['cleanup'], 16), 'restored slot')
    for a in (UINT, FIXED):
        base = int(plan['switch'][hex(a)]['base'], 16)
        pos = base-s.ro+900
        data = s.content
        s.content = data[:pos] + bytes([data[pos] ^ 1]) + data[pos+1:]
        reject('switch mutation '+hex(a), 'complete .rodata switch',
               lambda: s.switch(a, s.peers(a)))
        s.content = data
        require(base in s.switch(a, s.peers(a)).values(), 'restored switch')
    peer = s.peers(WRITE)[0]
    old = s.refs(peer)[111]
    s.refs(peer)[111] = (old[0], old[1]+8)
    reject('conflicting GOT', 'GOT peer disagreement', lambda: s.shared(WRITE))
    s.refs(peer)[111] = old
    s.shared(WRITE)
    # Remove the first any_num read on the proposed standard reader.
    selected = int(revised['ordinary_array']['selected'], 16)
    links = {a: {x['offset']: int(x['destination'], 16)
                 for x in plan['placements'][hex(a)]['assigned']} for a in ROOTS}
    old = s.refs(selected)[58]
    s.refs(selected)[58] = (old[0], old[1]+8)
    reject('missing any_num', 'counted array has 0 candidates', lambda: standard_array(s, links))
    s.refs(selected)[58] = old


def blind(compiled, fill):
    data = bytearray((root/u.TARGET).read_bytes())
    require(sha(data) == NODE == u.SHA256, 'node #115')
    text, = [s for s in u.sections(data) if s['name'] == '.text']
    for a, row in compiled.items():
        n = len(row['raw'])//2
        at = a-text['address']+text['offset']
        require(text['offset'] <= at <= text['offset']+text['size']-n, 'text bounds')
        data[at:at+n] = bytes([fill])*n
    image = u.Image(bytes(data), u.TARGET_NAMES)
    del data
    for a, row in compiled.items():
        n = len(row['raw'])//2
        require(image.body(a, n) == bytes([fill])*n, 'redaction')
        del image.fdes[a]
    s = Search(image, compiled)
    first, plan = s.run()
    require(sha(canonical(plan)) == FIRST, 'changed first prediction')
    revised, evidence = refine(s, plan)
    require(sha(canonical(evidence)) == SECOND, 'changed refined prediction')
    print('PASS eight complete functions withheld', hex(fill), FIRST, SECOND)
    if fill == 0xcc:
        controls(s, plan, evidence)
    Search.refs.cache_clear()
    Search.peers.cache_clear()
    return first, plan, revised, evidence


def reference(row):
    if isinstance(row, list) or 'path' not in row:
        return row
    obj = json.loads((root/row['path']).read_bytes())
    for k in row['pointer']:
        obj = obj[k]
    return obj


def prior(entry, truth, row):
    chain = []
    start = entry['start']
    while entry:
        require(entry['start'] == start and entry['end'] == start+len(truth)
                and entry['target_body_sha256'] == sha(truth), 'prior extent')
        doc = entry['source']
        blob = (root/doc['path']).read_bytes()
        require(doc['encoding'] in ('binary', 'hex'), 'source encoding')
        if doc['encoding'] == 'hex':
            blob = bytes.fromhex(blob.decode())
        offset = doc['offset']
        source = blob[offset:offset+len(truth)]
        require(sha(source) == doc['body_sha256'], 'prior source hash')
        masks = reference(entry['relocations'])
        result = compare(source, truth, masks)
        require(result['relocation_qualified'] and all(
                [f['offset'], f.get('kind', f.get('type')), f['addend']] in row['fields']
                and f.get('width', 4) == 4 for f in masks), 'prior field mismatch')
        chain.append(dict(path=doc['path'], source_sha256=sha(source), comparison=result,
                          offsets=sorted(f['offset'] for f in masks)))
        entry = reference(entry.get('prior_candidate', {}))
    require(chain[-1]['source_sha256'] == row['sha256'] and
            chain[-1]['offsets'] == sorted(k for k, _, _ in row['fields']), 'prior compiler input')
    return chain


def instructions(md, code, a):
    ins = list(md.disasm(code, a))
    require(ins[-1].address+ins[-1].size == a+len(code), 'linear coverage')
    result = {}
    for i in ins:
        for op in i.operands:
            if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                k, dest = i.address-a+i.disp_offset, i.address+i.size+op.mem.disp
            elif op.type == cs.CS_OP_IMM and (i.group(cs.CS_GRP_CALL) or i.group(cs.CS_GRP_JUMP)):
                k, dest = i.address-a+i.imm_offset, op.imm
                if a <= dest < a+len(code):
                    continue
            else:
                continue
            result[k] = dict(destination=hex(dest), offset=k, pc=hex(i.address),
                             op=i.mnemonic, raw=i.bytes.hex())
    return result


def incoming(t, md):
    evidence = []
    with (root/LEDGER/'edges.tsv').open() as f:
        for e in csv.DictReader(f, delimiter='\t'):
            if e['target'] not in set(map(hex, ROOTS)):
                continue
            a, k = int(e['start'], 16), int(e['field'], 16)
            op = instructions(md, t.body(a, t.fdes[a]['end']-a), a)[k-a]
            require(op['destination'] == e['address'] == e['target'] and
                    op['op'] == e['instruction'] == 'call' and op['pc'] == e['pc'] and
                    e['lane'] == 'dependency' and e['mode'] == 'branch', 'incoming call')
            evidence.append(e)
    require(Counter(int(e['target'], 16) for e in evidence)
            == Counter([VEC, UINT, FIXED, FIXED, WRITE, LOG, OPT, DROP, DROP]), 'nine direct calls')
    with (root/LEDGER/'slots.tsv').open() as f:
        slot, = [e for e in csv.DictReader(f, delimiter='\t') if e['target'] in set(map(hex, ROOTS))]
    require(slot['lane'] == 'dependency' and int(slot['target'], 16) == VISITOR
            and slot['relocation'] == '8' and slot['slot'] == '0x6449538', 'task slot entry')
    return dict(calls=evidence, pointer=slot)


def alternatives(a, truth, plan, body, masks):
    rejected, accepted = {}, {}
    for label, updates in plan['alternatives'][hex(a)].items():
        altered = bytearray(body)
        for k, v in updates.items():
            pack_into('<i', altered, int(k), int(v, 16)-a-int(k)-4)
        status = compare(altered, truth, masks)
        if status['relocation_qualified']:
            require(a == UINT and set(map(int, updates)) <= set(MASKED[UINT]),
                    'accepted a change outside unresolved fields')
            accepted[label] = status['raw_equal']
        else:
            rejected[label] = status['non_relocation_difference_offsets']
    if a == UINT:
        # Report all four combinations. No branch selected based on this test.
        q = [int(v, 16) for v in plan['expected'][f'{a:x}+454'][2]]
        for x in q:
            for y in q:
                altered = bytearray(body)
                for k, v in zip(MASKED[a], (x, y)):
                    pack_into('<i', altered, k, v-a-k-4)
                status = compare(altered, truth, masks)
                require(status['relocation_qualified'], 'overload set drift')
                accepted[f'{x:x} {y:x}'] = status['raw_equal']
        require(sum(accepted[k] for k in accepted if k[0].isdigit()) == 1, 'one observed pairing')
    print('CONTROL', hex(a), len(rejected), 'rejected outside masks', len(accepted),
          'allowed by residual masks')
    return rejected, accepted


def evaluate(compiled, first, plan, revised, evidence):
    t = u.load_target()
    previous = json.loads((HERE/'previous.json').read_bytes())
    require(list(previous) == list(map(hex, ROOTS)), 'frozen scope')
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    edges = incoming(t, md)
    counts = Counter()
    records, output, initial = [], bytearray(), []
    for a, row in compiled.items():
        job = previous[hex(a)]
        old = job['row']
        body = revised[a]
        n = len(body)
        require(t.fdes[a]['end'] == a+n and len(first[a]) == n, 'complete FDE')
        unwind = frame(t, a)
        require(unwind == plan['peers'][hex(a)]['frame'], 'outside peer unwind')
        truth = t.body(a, n)
        chain = prior(old, truth, row)
        require(len(chain) == 2, 'both predecessors')
        delta = [k for k, *_ in row['fields'] if first[a][k:k+4] != truth[k:k+4]]
        unequal = sum(x != y for x, y in zip(first[a], truth))
        require(delta == {UINT: [454, 1655], FIXED: [421]}.get(a, []), 'initial mismatches')
        initial.append(f"{a:#x} {n} {len(row['fields'])} unwind True mismatched fields {delta} unequal bytes {unequal}")
        counts['initial_unequal_bytes'] += unequal
        counts['initial_missed_fields'] += len(delta)
        old_masks = reference(old['relocations'])
        masks = [f for f in old_masks if f['offset'] in MASKED.get(a, [])]
        require([f['offset'] for f in masks] == list(MASKED.get(a, [])), 'remaining masks')
        result = compare(body, truth, masks)
        require(result['relocation_qualified'] and result['raw_equal'] == (a != UINT), 'final link')
        fields = evidence['revised'][hex(a)]['assigned']
        observed = instructions(md, truth, a)
        require(set(observed) == {k for k, *_ in row['fields']} and
                {k: item['destination'] for k, item in observed.items() if k not in MASKED.get(a, [])} ==
                {f['offset']: f['destination'] for f in fields}, 'all retained references')
        rejected, accepted = alternatives(a, truth, plan, body, masks)
        masked_bytes = {i for k in MASKED.get(a, []) for i in range(k, k+4)}
        for k in range(n):
            bad = bytearray(body)
            bad[k] ^= 1
            control = compare(bad, truth, masks)
            require(control['relocation_qualified'] == (k in masked_bytes), 'byte mutation result')
            counts['byte_flips_masked' if k in masked_bytes else 'byte_flips_rejected'] += 1
        for f in fields:
            bad = bytearray(body)
            pack_into('<i', bad, f['offset'], f['displacement']+1)
            require(not compare(bad, truth, masks)['relocation_qualified'], 'field shift accepted')
            counts['field_shifts_rejected'] += 1
        for f in old_masks:
            bad = bytearray(body)
            bad[f['offset']] ^= 1
            require(compare(bad, truth, old_masks)['relocation_qualified'] and
                    compare(bad, truth, masks)['relocation_qualified'] ==
                    (f['offset'] in masked_bytes), 'old mask control')
            counts['old_mask_controls'] += 1
        old_stats = chain[0]['comparison']
        counts.update(windows=1, exact_functions=int(result['raw_equal']),
                      exact_function_bytes=n if result['raw_equal'] else 0,
                      compared_bytes=n, raw_equal_bytes=result['raw_equal_bytes'],
                      old_equal_bytes=old_stats['raw_equal_bytes'],
                      old_mask_bytes=old_stats['relocation_bytes'], fields=len(row['fields']),
                      assigned=len(fields), masked_bytes=len(masked_bytes),
                      alternatives_rejected=len(rejected), peer_frames=1,
                      compiler_frames=int(a in (UINT, FIXED)))
        records.append(dict(id=old['id'], component=old['component'], dependency=old['dependency'],
                            start=a, end=a+n, length=n, source_offset=len(output),
                            source_body_sha256=sha(body), target_body_sha256=sha(truth),
                            compiler_sha256=row['sha256'], owner_shard=job['shard'], predecessors=chain,
                            observed=list(observed.values()), relocations=masks, placed=result,
                            first=dict(comparison=compare(first[a], truth, []), missed_fields=delta),
                            prior_mask_bytes=old_stats['relocation_bytes'], rejected=rejected,
                            accepted_by_mask=accepted, frame=dict(fde=hex(t.frame(a)['fde']), **unwind),
                            has_compiler_frame=a in (UINT, FIXED)))
        output.extend(body)
        print('PASS', hex(a), len(fields), 'of', len(row['fields']), 'fields',
              old_stats['raw_equal_bytes'], '=>', result['raw_equal_bytes'], 'of', n, sha(body))
    check_file('first-comparison.log', ('\n'.join(initial)+'\n').encode())
    require(counts == Counter(windows=8, compared_bytes=6295, fields=113, assigned=111,
                              exact_functions=7, exact_function_bytes=4229,
                              old_mask_bytes=376, masked_bytes=8, old_equal_bytes=5940,
                              raw_equal_bytes=6287, peer_frames=8, compiler_frames=2,
                              byte_flips_masked=8, byte_flips_rejected=6287,
                              field_shifts_rejected=111, old_mask_controls=94,
                              initial_missed_fields=3, initial_unequal_bytes=6,
                              alternatives_rejected=67), 'summary drift')
    print('PASS', json.dumps(counts, sort_keys=True))
    result = dict(work_item='RE-009-i3910-wave639', target_sha256=NODE, summary=dict(counts),
                  records=records, incoming=edges, placed_sha256=sha(output),
                  previous_sha256=sha((HERE/'previous.json').read_bytes()),
                  compiler_sha256=sha(canonical(compiled)), prediction_sha256=FIRST,
                  refinement_sha256=SECOND,
                  inputs={p: sha((HERE/p).read_bytes()) for p in ['objects.json', 'inputs.json']})
    check_file('placed.bin', bytes(output))
    check_file('comparison.json', canonical(result))
    if args.propose:
        propose(previous, result)


def propose(previous, result):
    windows = []
    for j, rec in enumerate(result['records']):
        old = previous[hex(rec['start'])]['row']
        require(old['id'] == rec['id'] and old['start'] == rec['start'] and old['end'] == rec['end']
                and old['target'] == 'node115' and old['component'] == 'foundation'
                and old['dependency'] == rec['dependency'], 'identity and ownership')
        source = dict(path=STUB+'placed.bin', encoding='binary', offset=rec['source_offset'],
                      length=rec['length'], body_sha256=rec['source_body_sha256'])
        basis = 'Complete compiler section and #115 FDE. All eight windows withheld. '
        basis += {UINT: 'Two equivalent sequence overloads remain masked.',
                  DROP: 'Receipt cleanup uses the documented layout and caller partition.',
                  FIXED: 'Counted sequence distinguished from the extension adapter on second pass.'
                  }.get(rec['start'], 'Disjoint calls, peers and data roles.')
        row = dict(old, source=source, evidence=STUB+'comparison.json', prior_candidate=old,
                   source_kind='Rust compiler section linked using disjoint code and data',
                   boundary_basis=basis)
        if rec['relocations']:
            row['relocations'] = dict(path=STUB+'comparison.json', pointer=['records', j, 'relocations'])
        else:
            del row['relocations']
        windows.append(row)
    directory = args.export or HERE
    pins = {STUB+name: sha((directory/name).read_bytes())
            for name in ['placed.bin', 'comparison.json', 'prediction.json', 'refinement.json']}
    for name in ('previous.json', 'inputs.json', 'objects.json'):
        pins[STUB+name] = sha((HERE/name).read_bytes())
    args.propose.write_text(json.dumps(dict(windows=windows, data_windows=[], evidence_sha256=pins),
                                       indent=2)+'\n')
    print('PASS eight existing owners with complete priors', sha(args.propose.read_bytes()))


def main():
    print('node #115', NODE, 'Python', sys.version.split()[0], 'Capstone', cs.__version__)
    compiled = compiler(root)
    print('PASS compiler extract', sha(canonical(compiled)))
    result = blind(compiled, 0)
    require(result == blind(compiled, 0xcc), 'redaction sensitivity')
    check_file('prediction.json', canonical(result[1]))
    check_file('refinement.json', canonical(result[3]))
    evaluate(compiled, *result)


if __name__ == '__main__':
    main()
