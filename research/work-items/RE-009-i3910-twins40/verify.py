#!/usr/bin/env python3
"""Verify 13 external Storage functions with every measured body withheld."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
from struct import iter_unpack, pack_into
import sys

import capstone as cs

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ap = ArgumentParser(description=__doc__, allow_abbrev=False)
ap.add_argument('--root', type=Path, default=HERE.parents[2])
ap.add_argument('--export', type=Path, help='write a fresh comparison to another directory')
ap.add_argument('--propose', type=Path, help='write replacements without modifying any registries')
ap.add_argument('--isolated-prediction', action='store_true',
                help='only use the separated compiler records and the redacted image')
args = ap.parse_args()
root = args.root.resolve()
sys.path.insert(0, str(root/'tools'))
import unwind_compare_115 as u
from byte_progress import compare
from inputs import (ROOTS, NODE, ITEMS, STATIC, HASH, ARCHIVE, GROUP_A, GROUP_B, REFS, DROPS,
                    EXPECTED, compiler, canonical, sha, frame)
from predict import Search
from unwind_compare_115 import require

BASE = '49bd592fdcd0d9d4d4c80d981ad292c909b182c2'
FROZEN = '0a76852bda620278d7d0d0f2b649fc949daf51b84a39946939a5d5f13b2472e4'
STUB = ITEMS + '/RE-009-i3910-twins40/'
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


def controls(s, plan):
    s.notes = defaultdict(dict)
    s.alternatives = defaultdict(dict)
    def swap(key, value, cache, tag, msg, rule):
        original = cache[key]
        cache[key] = value
        try:
            reject(tag, msg, rule)
        finally:
            cache[key] = original
    slot = int(plan['clone']['slot'], 16)
    swap(slot, 0, s.rel, 'missing static entry', 'bytes clone entry', s.static)
    swap(7, ('lea', 0), s.refs(REFS[0]-16), 'broken bracketing pair',
         'bracketing error tables', lambda: s.same_spacing(REFS[0], 120))
    from_vtable = int(plan['anyhow'][hex(REFS[0])]['table'], 16)
    other = int(plan['anyhow'][hex(REFS[1])]['table'], 16)
    swap(from_vtable+24, s.rel[other+24], s.rel, 'wrong TypeId',
         'anyhow local spacing and TypeId disagree', s.anyhow)
    slot = 0x38c2690
    swap(851, s.refs(slot)[872], s.refs(slot), 'wrong checkpoint constructor unwind',
         'partial construction unwind', s.checkpoints)
    anchor = int(plan['checkpoint']['other'][1], 16)
    wrong = int(plan['checkpoint']['trees'][1][0], 16)
    swap(85, ('jmp', wrong), s.refs(anchor), 'inconsistent cleanup edges',
         'external agreement', s.checkpoints)
    counter = int(plan['archive']['replicas'][0], 16)
    swap(102, s.refs(counter)[41], s.refs(counter), 'wrong archive cleanup',
         'drop counterparts', s.archive)
    peer = s.peers(GROUP_A[0])[0]
    swap(24, ('call', 0), s.refs(peer), 'wrong GOT vote', 'vote ',
         lambda: s.vote(GROUP_A[0], [24]))
    saved = s.content
    for which, key, delta, func, msg in [
            ('switch', 'selected', 16, s.switch, 'complete envelope table'),
            ('display', 'address', 0, s.display, 'unique Display literal')]:
        pos = int(plan[which][key], 16)-s.ro+delta
        s.content = saved[:pos]+bytes([saved[pos] ^ 1])+saved[pos+1:]
        reject('one wrong byte in '+which, msg, func)
        s.content = saved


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
    bodies, plan = s.run()
    require(sha(canonical(plan)) == FROZEN, 'changed prediction')
    print('PASS 13 complete functions withheld', hex(fill), FROZEN)
    if fill == 0xcc:
        controls(s, plan)
    Search.refs.cache_clear()
    Search.peers.cache_clear()
    return bodies, plan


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
    calls, slots = [], []
    with (root/LEDGER/'edges.tsv').open() as f:
        for e in csv.DictReader(f, delimiter='\t'):
            if e['target'] not in set(map(hex, ROOTS)):
                continue
            a, k = int(e['start'], 16), int(e['field'], 16)
            op = instructions(md, t.body(a, t.fdes[a]['end']-a), a)[k-a]
            require(op['destination'] == e['address'] == e['target'] and
                    op['op'] == e['instruction'] and op['pc'] == e['pc'], 'incoming reference')
            calls.append(e)
    sec = t.secs['.rela.dyn']
    data = t.data[sec['offset']:sec['offset']+sec['size']]
    rel = {q: v for q, kind, v in iter_unpack('<QQq', data) if kind == 8}
    with (root/LEDGER/'slots.tsv').open() as f:
        for e in csv.DictReader(f, delimiter='\t'):
            if e['target'] in set(map(hex, ROOTS)):
                require(e['relocation'] == '8' and rel[int(e['slot'], 16)] == int(e['target'], 16),
                        'incoming pointer')
                slots.append(e)
    require(len(calls) == 11 and len(slots) == 7 and
            {int(x['target'], 16) for x in calls + slots} == set(ROOTS), 'storage ledger')
    return dict(code=calls, pointers=slots)


def previous_comparison(a, old, truth, compiled, catalogues):
    n = len(truth)
    require(old['target'] == 'node115' and old['start'] == a and old['end'] == a+n
            and old['target_body_sha256'] == sha(truth), 'original extent')
    doc = old['source']
    block = (root/doc['path']).read_bytes()
    require(doc['encoding'] in ('binary', 'hex'), 'encoding')
    if doc['encoding'] == 'hex':
        block = bytes.fromhex(block.decode())
    source = block[doc['offset']:doc['offset']+n]
    require(sha(source) == doc['body_sha256'], 'original source')
    ix = old['relocations']
    if ix['path'] not in catalogues:
        catalogues[ix['path']] = json.loads((root/ix['path']).read_bytes())
    fields = catalogues[ix['path']]
    for k in ix['pointer']:
        fields = fields[k]
    require(sorted(x['offset'] for x in fields) == sorted(k for k, *_ in compiled['fields']),
            'same field offsets')
    kinds = {k: (kind, add) for k, kind, add in compiled['fields']}
    changed = []
    for field in fields:
        k, kind = field['offset'], field.get('kind', field.get('type'))
        require(field.get('width', 4) == 4 and field['addend'] == kinds[k][1], 'width and addend')
        if kind != kinds[k][0]:
            require(a in GROUP_A+GROUP_B and k in (24, 149) and (kind, kinds[k][0]) == (9, 41)
                    and field.get('filled_in_source'), 'unexpected historical field difference')
            changed.append(k)
    stats = compare(source, truth, fields)
    require(stats['relocation_qualified'], 'historical normalized comparison')
    return dict(path=doc['path'], sha256=sha(source), masks=fields,
                prior_gotpcrel_instead_of_gotpcrelx=changed, comparison=stats)


def compare_all(compiled, bodies, plan):
    previous = json.loads((HERE/'previous.json').read_bytes())
    require(list(previous) == list(map(hex, ROOTS)), 'scope')
    t = u.load_target()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    references = incoming(t, md)
    counts, cache = Counter(), {}
    rows, output = [], bytearray()
    for a in ROOTS:
        key = hex(a)
        job, candidate = previous[key], bodies[a]
        old = job['row']
        extent = len(candidate)
        require(t.fdes[a]['end'] == a+extent, 'whole FDE')
        truth = t.body(a, extent)
        predecessor = previous_comparison(a, old, truth, compiled[a], cache)
        result = compare(candidate, truth, [])
        require(result['raw_equal'], 'unmasked comparison '+key)
        f = frame(t, a)
        require(plan['cohorts'][key]['frame'] == f, 'disjoint peer unwind')
        fields = plan['placements'][key]['assigned']
        actual = instructions(md, truth, a)
        require({k: v['destination'] for k, v in actual.items()} ==
                {x['offset']: x['destination'] for x in fields}, 'all observed references')
        if a == EXPECTED:
            obj = json.loads((HERE/'display.json').read_bytes())
            require(obj['thin']['frame'] == f and obj['plain']['frame']['range'] != extent,
                    'genuine error compiler frame')
        rejected = {}
        for why, edits in plan['alternatives'][key].items():
            alt = bytearray(candidate)
            for k, dest in edits.items():
                pack_into('<i', alt, int(k), int(dest, 16)-a-int(k)-4)
            status = compare(alt, truth, [])
            require(not status['raw_equal'], 'accepted '+why)
            rejected[why] = status['raw_difference_offsets']
        for i in range(extent):
            alt = bytearray(candidate)
            alt[i] ^= 1
            require(not compare(alt, truth, [])['raw_equal'], 'byte mutation')
            counts['byte_flips_rejected'] += 1
        for field in fields:
            alt = bytearray(candidate)
            pack_into('<i', alt, field['offset'], field['displacement']+1)
            require(not compare(alt, truth, [])['raw_equal']
                    and compare(alt, truth, predecessor['masks'])['relocation_qualified'],
                    'field shift or prior mask')
            counts['displacements_rejected'] += 1
        rec = dict(id=old['id'], component=old['component'], dependency=old.get('dependency'),
                   shard=job['shard'], start=a, end=a+extent, source_offset=len(output),
                   source_length=extent, source_body_sha256=sha(candidate), target_body_sha256=sha(truth),
                   compiler_sha256=compiled[a]['sha256'], prior=predecessor, comparison=result,
                   relocations=[], placed_relocations=len(fields), surviving_relocations=0,
                   observed=list(actual.values()), frame=dict(fde=hex(t.frame(a)['fde']), **f),
                   rejected=rejected)
        rows.append(rec)
        output.extend(candidate)
        prev = predecessor['comparison']
        counts.update(windows=1, bytes=extent, prior_equal=prev['raw_equal_bytes'],
                      prior_masked=prev['relocation_bytes'], raw_equal=result['raw_equal_bytes'],
                      fields=len(fields), current_masked=0, alternatives_rejected=len(rejected),
                      peer_frames=1, compiler_frames=int(a == EXPECTED))
        print('PASS', key, old['component'], prev['raw_equal_bytes'], '=>', extent, 'equal',
              len(fields), 'fields', len(rejected), 'alternatives rejected', sha(candidate))
    require(counts == Counter(windows=13, bytes=1778, prior_equal=1658, prior_masked=312,
                              raw_equal=1778, fields=78, alternatives_rejected=194,
                              peer_frames=13, compiler_frames=1, byte_flips_rejected=1778,
                              displacements_rejected=78), 'summary drift')
    print('PASS', json.dumps(counts, sort_keys=True))
    report = dict(work_item='RE-009-i3910-twins40', baseline=BASE, target_sha256=NODE,
                  summary=dict(counts), records=rows, incoming=references, prediction_sha256=FROZEN,
                  previous_sha256=sha((HERE/'previous.json').read_bytes()),
                  compiler_sha256=sha(canonical(compiled)), placed_sha256=sha(output))
    check_file('placed.bin', bytes(output))
    check_file('comparison.json', canonical(report))
    if args.propose:
        propose(previous, report)


def propose(previous, report):
    windows = []
    for rec in report['records']:
        job = previous[hex(rec['start'])]
        old = job['row']
        require(old['id'] == rec['id'] and old['target_body_sha256'] == rec['source_body_sha256']
                and old['component'] == rec['component'] and old.get('dependency') == rec['dependency'],
                'owner unchanged')
        source = dict(path=STUB+'placed.bin', encoding='binary', offset=rec['source_offset'],
                      length=rec['source_length'], body_sha256=rec['source_body_sha256'])
        basis = 'Whole Linux #115 FDE. 13 bodies withheld, no remaining masks. '
        basis += {EXPECTED: 'Fresh ValueWriteError Display body, literal and unwind match.',
                  ARCHIVE: 'Archive sibling and residual direct caller partition.',
                  HASH: 'Once initializer family, visitor offsets and complete switch.'
                  }.get(rec['start'], 'Independent disjoint tables, code and frame checks.')
        current = dict(old, source=source, evidence=STUB+'comparison.json', prior_candidate=old,
                       source_kind='Rust compiler section with disjoint reference predictions',
                       boundary_basis=basis)
        del current['relocations']
        windows.append(current)
    directory = args.export or HERE
    pins = {STUB+f: sha((directory/f).read_bytes())
            for f in ['placed.bin', 'prediction.json', 'comparison.json', 'compiler.json']}
    for f in ('previous.json', 'display.json'):
        pins[STUB+f] = sha((HERE/f).read_bytes())
    args.propose.write_text(json.dumps(dict(windows=windows, data_windows=[], evidence_sha256=pins),
                                       indent=2)+'\n')
    print('PASS unchanged owners with nested priors', sha(args.propose.read_bytes()))


def main():
    print('node #115', NODE, 'Python', sys.version.split()[0], 'Capstone', cs.__version__)
    if args.isolated_prediction:
        require(args.export and not args.propose, 'use --export alone for isolated prediction')
        rows = json.loads((HERE/'compiler.json').read_bytes())
        compiled = {a: rows[str(a)] for a in ROOTS}
        require(sha(canonical(compiled)) == '2459d7df8ae72882296ae57543251bfad33dd394472f8fec57efe7b6aadaf988',
                'isolated input hash')
    else:
        compiled = compiler(root)
    check_file('compiler.json', canonical(compiled))
    result = blind(compiled, 0)
    require(result == blind(compiled, 0xcc), 'redaction sensitivity')
    check_file('prediction.json', canonical(result[1]))
    if args.isolated_prediction:
        print('PASS isolated predictions without previous rows or comparisons')
        return
    compare_all(compiled, *result)


if __name__ == '__main__':
    main()
