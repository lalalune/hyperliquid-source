#!/usr/bin/env python3
"""Verify five Foundation callees of the archive and file snapshot readers."""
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
from inputs import (NODE, ROOTS, ENUM, MAP, SYSTEM, RECEIPT, LENGTH, ITEMS, OBJECTS, FRAMES,
                    canonical, compiler, frame, sha)
from predict import PARENT, BIN, INFO, Search, place
from unwind_compare_115 import require

FROZEN = 'cd1b2f91f1b90223088fccbd6f23d3a8daf3e9dc71331c812c972eda0313cf12'
STUB = ITEMS + '/RE-009-i3910-rmp37/'
PRECEDENT = 'RE-008-alt-state-type-decoders'
EDGES = 'RE-009-i3910-storage-integration/edges.tsv'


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


def controls(s, plan):
    # Perturb only disjoint evidence while the held bytes are still absent.
    s.notes = defaultdict(dict)
    cohort, _ = s.shared(MAP)
    q = int(plan['numeric'][hex(MAP)]['slot'], 16)
    saved = s.rel.pop(q)
    reject('missing numeric slot', 'numeric GOT midpoint', lambda: s.numeric(MAP, cohort))
    s.rel[q] = saved
    require(s.numeric(MAP, cohort)[167] == q, 'slot restored')
    tab = int(plan['expected'][hex(MAP)]['table'], 16)
    saved = s.rel.pop(tab+24)
    reject('lost Expected method', 'byte reader Expected', lambda: s.defaults(MAP, cohort))
    s.rel[tab+24] = saved
    s.defaults(MAP, cohort)
    loc = int(plan['switch'][hex(MAP)]['base'], 16)
    pos = loc - s.ro + 900
    data = s.content
    s.content = data[:pos] + bytes([data[pos] ^ 1]) + data[pos+1:]
    reject('one bad entry in second switch', 'complete .rodata switch', lambda: s.switch(MAP, cohort))
    s.content = data
    require(s.switch(MAP, cohort)[135] == loc, 'switch restored')
    peer = s.peers(SYSTEM)[0]
    q = s.refs(peer).get(900)
    s.refs(peer)[900] = ('lea', 0 if q[1] == s.edge(PARENT, 100) else s.edge(PARENT, 100))
    reject('move disjoint peer between cohorts', 'consensus', lambda: s.shared(SYSTEM))
    s.refs(peer)[900] = q
    s.shared(SYSTEM)


def blind(compiled, fill):
    data = bytearray((root/u.TARGET).read_bytes())
    require(sha(data) == NODE == u.SHA256, 'node #115')
    text, = [s for s in u.sections(data) if s['name'] == '.text']
    for a, (_, _, n) in ROOTS.items():
        at = a-text['address']+text['offset']
        require(text['offset'] <= at <= text['offset']+text['size']-n, 'text bounds')
        data[at:at+n] = bytes([fill])*n
    image = u.Image(bytes(data), u.TARGET_NAMES)
    del data
    for a, (_, _, n) in ROOTS.items():
        require(image.body(a, n) == bytes([fill])*n, 'redaction')
        del image.fdes[a]
    s = Search(image, compiled)
    bodies, plan = s.run()
    require(sha(canonical(plan)) == FROZEN, 'frozen predictions')
    print('PASS five complete functions withheld', hex(fill), FROZEN)
    if fill == 0xcc:
        controls(s, plan)
    Search.refs.cache_clear()
    Search.peers.cache_clear()
    return bodies, plan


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


def parents(image, md, compiled):
    objects = json.loads((root/ITEMS/OBJECTS).read_bytes())
    records, incoming = {}, []
    # Verify the disjoint parent fingerprints against unlinked compiler bytes.
    for a, key, work, offset, size in [(BIN, 'bin', 'RE-009-i3910-archive-bin', 0, 1983),
                                      (PARENT, 'evm', PRECEDENT, 45737, 12255),
                                      (INFO, 'misc', PRECEDENT, 110169, 4576)]:
        obj = objects[key]
        fn = obj['sections'][obj['symbol']]
        source = (root/ITEMS/work/'bodies.bin').read_bytes()[offset:offset+size]
        body = image.body(a, size)
        normalized = bytearray(body)
        operands = instructions(md, body, a)
        names = {}
        for k, kind, addend, symbol in fn['refs']:
            require(k in operands and source[k:k+4] == bytes(4), 'external parent field')
            normalized[k:k+4] = bytes(4)
            names[k] = symbol
        require(image.fdes[a]['end'] == a+size and source == normalized and
                sha(source) == fn['sha256'], 'external parent compiler identity')
        records[hex(a)] = dict(start=hex(a), length=size, unplaced_sha256=sha(source),
                               observed_sha256=sha(body), refs=len(names),
                               symbol=obj['symbol'], methods={})
        for dest, fields in {SYSTEM: (489, 1847, 11500, 12176),
                             RECEIPT: (360, 1862, 11513, 12209),
                             MAP: (872, 1832, 11420, 12143)}.items():
            for j, k in enumerate(fields):
                if a != (BIN if j < 2 else PARENT):
                    continue
                token = 'visit_u8' if j == 0 else 'drop_in_place'
                require(token in names[k] and ROOTS[dest][1] in names[k], 'outside callback symbol')
                records[hex(a)]['methods'][str(k)] = dict(symbol=names[k], **operands[k])
        for dest, row in compiled.items():
            for k in (k for k in names if names[k] == row['symbol']):
                op = operands[k]
                require(op['destination'] == hex(dest) and op['op'] == 'call', 'typed parent call')
                incoming.append(dict(start=hex(a), **op))
    expected = Counter()
    with (root/ITEMS/EDGES).open() as f:
        for e in csv.DictReader(f, delimiter='\t'):
            if e['target'] in map(hex, ROOTS):
                require((e['lane'], e['mode'], e['instruction']) == ('storage', 'branch', 'call')
                        and e['target'] == e['address'], 'ledger classification')
                expected[e['start'], e['pc'], int(e['field'], 16)-int(e['start'], 16), e['target']] += 1
    require(Counter((r['start'], r['pc'], r['offset'], r['destination']) for r in incoming) == expected
            and len(incoming) == 11, 'all incoming edges')
    print('PASS 3 compiler parent sections, 12 typed helper references, 11 incoming Storage calls')
    return dict(external=records, incoming=incoming)


def alternatives(a, row, truth, plan):
    def links(key):
        return {r['offset']: int(r['destination'], 16) for r in plan['placements'][hex(key)]['assigned']}
    targets = links(a)
    options = {}
    if a == ENUM:
        options.update({f'different unit error {q}': {496: int(q, 16)}
                        for q in plan['enum']['unit_inbound'] if int(q, 16) != targets[496]})
        require(len(options) == 23, 'unit alternatives')
    if a in (SYSTEM, MAP, RECEIPT):
        k = 167 if a == MAP else 166
        options.update({f'neighbor {delta}': {k: targets[k]+delta} for delta in (-8, 8)})
        k = 201 if a == MAP else 200
        options['wrong switch addend'] = {k: targets[k]-900}
    if a in (SYSTEM, RECEIPT):
        other = links(RECEIPT if a == SYSTEM else SYSTEM)
        options['entire other vector role'] = other
        options['array via byte visitor'] = {440: targets[1203]}
        options['Expected for other vector'] = {k: other[k] for k in (303, 1449, 1552, 1608, 1630)}
    if a == MAP:
        options['exchange tuple handlers'] = {484: targets[1273], 1273: targets[484]}
        options['exchange map and sequence'] = {310: targets[484], 484: targets[310]}
    if a == LENGTH:
        options['other identical Display'] = {51: next(int(q, 16) for q in plan['info']['thunks']
                                                       if int(q, 16) != targets[51])}
    rejected = {}
    for name, changes in options.items():
        bad, _ = place(row, a, targets | changes)
        status = compare(bad, truth, [])
        require(not status['raw_equal'], 'accepted '+name)
        rejected[name] = status['raw_difference_offsets']
    print('REJECT', hex(a), len(rejected), 'alternative links')
    return rejected


def evaluate(compiled, bodies, plan):
    t = u.load_target()
    previous = json.loads((HERE/'previous.json').read_bytes())
    require(list(previous) == list(map(hex, ROOTS)), 'frozen scope')
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    edges = parents(t, md, compiled)
    counts = Counter()
    records, output = [], bytearray()
    for a, row in compiled.items():
        job = previous[hex(a)]
        old = job['row']
        n = ROOTS[a][2]
        body = bodies[a]
        require(t.fdes[a]['end'] == a+n and len(body) == n, 'complete FDE')
        unwind = frame(t, a)
        require(unwind == plan['peers'][hex(a)]['frame'], 'outside peer unwind')
        if a == ENUM:
            require(unwind == row['object_frame'], 'compiler enum unwind')
        truth = t.body(a, n)
        chain = prior(old, truth, row)
        result = compare(body, truth, [])
        require(result['raw_equal'], 'zero mask link')
        fields = plan['placements'][hex(a)]['assigned']
        observed = instructions(md, truth, a)
        require({k: item['destination'] for k, item in observed.items()} ==
                {f['offset']: f['destination'] for f in fields}, 'all observed references')
        rejected = alternatives(a, row, truth, plan)
        for k in range(n):
            bad = bytearray(body)
            bad[k] ^= 1
            require(not compare(bad, truth, [])['raw_equal'], 'accepted byte mutation')
            counts['byte_flips_rejected'] += 1
        for f in fields:
            bad = bytearray(body)
            pack_into('<i', bad, f['offset'], f['displacement']+1)
            require(not compare(bad, truth, [])['raw_equal'], 'accepted field shift')
            counts['field_shifts_rejected'] += 1
        masks = reference(old['relocations'])
        for f in masks:
            bad = bytearray(body)
            bad[f['offset']] ^= 1
            require(compare(bad, truth, masks)['relocation_qualified'] and
                    not compare(bad, truth, [])['raw_equal'], 'old mask control')
            counts['old_mask_controls'] += 1
        old_stats = chain[0]['comparison']
        counts.update(windows=1, exact_bytes=n, old_equal_bytes=old_stats['raw_equal_bytes'],
                      old_mask_bytes=old_stats['relocation_bytes'], fields=len(fields),
                      alternatives_rejected=len(rejected), peer_frames=1,
                      compiler_frames=int(a == ENUM))
        records.append(dict(id=old['id'], component=old['component'], dependency=old['dependency'],
                            start=a, end=a+n, length=n, source_offset=len(output), symbol=row['symbol'],
                            source_body_sha256=sha(body), target_body_sha256=sha(truth),
                            compiler_sha256=row['sha256'], owner_shard=job['shard'], predecessors=chain,
                            observed=list(observed.values()), relocations=[], placed=result,
                            prior_mask_bytes=old_stats['relocation_bytes'], rejected=rejected,
                            frame=dict(fde=hex(t.frame(a)['fde']), **unwind),
                            has_compiler_frame=a == ENUM))
        output.extend(body)
        print('PASS', hex(a), len(fields), 'fields', old_stats['raw_equal_bytes'], '=>', n,
              sha(body), 'compiler+peer frame' if a == ENUM else 'peer frame')
    require(dict(counts) == dict(windows=5, exact_bytes=6684, old_equal_bytes=6465,
                                 old_mask_bytes=248, fields=128, alternatives_rejected=41,
                                 peer_frames=5, compiler_frames=1, byte_flips_rejected=6684,
                                 field_shifts_rejected=128, old_mask_controls=62), 'joint counts')
    print('PASS', json.dumps(counts, sort_keys=True))
    result = dict(work_item='RE-009-i3910-rmp37', target_sha256=NODE, summary=dict(counts),
                  records=records, parents=edges, placed_sha256=sha(output),
                  previous_sha256=sha((HERE/'previous.json').read_bytes()),
                  compiler_sha256=sha(canonical(compiled)), prediction_sha256=FROZEN,
                  inputs={p: sha((root/ITEMS/p).read_bytes()) for p in [OBJECTS, FRAMES]})
    check_file('placed.bin', bytes(output))
    check_file('comparison.json', canonical(result))
    if args.propose:
        propose(previous, result)


def propose(previous, result):
    windows = []
    for rec in result['records']:
        job = previous[hex(rec['start'])]
        old = job['row']
        require(old['id'] == rec['id'] and old['start'] == rec['start'] and old['end'] == rec['end']
                and old['target'] == 'node115' and old['component'] == 'foundation'
                and old['dependency'] == 'vendored-crates', 'identity and ownership')
        source = dict(path=STUB+'placed.bin', encoding='binary', offset=rec['source_offset'],
                      length=rec['length'], body_sha256=rec['source_body_sha256'])
        row = dict(old, source=source, evidence=STUB+'comparison.json', prior_candidate=old,
                   source_kind='Rust compiler section linked using disjoint code and data',
                   boundary_basis='Complete compiler section and #115 FDE. Five functions hidden. '
                   + ('Enum unit error placement uses the documented use-count assumption.'
                      if rec['start'] == ENUM else 'Disjoint peer and reference predictions.'))
        del row['relocations']
        windows.append(row)
    directory = args.export or HERE
    pins = {STUB+name: sha((directory/name).read_bytes())
            for name in ['placed.bin', 'comparison.json', 'prediction.json']}
    pins[STUB+'previous.json'] = sha((HERE/'previous.json').read_bytes())
    args.propose.write_text(json.dumps(dict(windows=windows, data_windows=[], evidence_sha256=pins),
                                       indent=2)+'\n')
    print('PASS proposed five existing owners with complete priors', sha(args.propose.read_bytes()))


def main():
    print('node #115', NODE, 'Python', sys.version.split()[0], 'Capstone', cs.__version__)
    compiled = compiler(root)
    print('PASS compiler extract', sha(canonical(compiled)))
    result = blind(compiled, 0)
    require(result == blind(compiled, 0xcc), 'redaction sensitivity')
    check_file('prediction.json', canonical(result[1]))
    evaluate(compiled, *result)


if __name__ == '__main__':
    main()
