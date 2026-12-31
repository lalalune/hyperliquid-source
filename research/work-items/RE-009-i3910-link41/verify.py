#!/usr/bin/env python3
"""Verify 14 external Storage functions with every measured body withheld."""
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
ap = ArgumentParser(description=__doc__)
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
from inputs import (ROOTS, NODE, ITEMS, HEADER, MAP, INTO, SERIAL, CONCAT, CONTAINS, MIME,
                    DEBUG, SOME, BUF, TUPLE, PRINT, FLUSH, DISPLAY, compiler, canonical, sha, frame)
from receiver import refine
from predict import Search
from unwind_compare_115 import require

BASE = 'a75b51a99d25661bbe74bc854e1bbaf11841283f'
FIRST = '71b22372580363849b1ec3d575a3e7fc21ea6fc64a56c48bbe70ec8c5bfbfdc6'
FROZEN = 'a61c43734db9360e0d7cc4db906914f46798d482bd787a3675248c03d7c34bc5'
SOURCE = '49421824a917af18d0124a1ef8c40a75cf0550cfb4f828af572b652845bae06a'
STUB = ITEMS + '/RE-009-i3910-link41/'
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
    def edit(a, k, addr, tag, msg, fn):
        old = s.refs(a)[k]
        swap(k,(old[0],addr),s.refs(a),tag,msg,fn)

    edit(s.symbol('boundary'),190,s.edge(s.symbol('utf8'),47),'wrong integer alias',
         'usize and u64 GOT alias',s.display)
    edit(s.symbol('init'),22,0,'wrong shared stdout object','symbol transfer',s.printing)
    edit(s.symbol('guard_drop'),68,0,'wrong slice Location','guard matches',s.flush)
    edit(0x2a92a50,52,0,'conflicting header writer','external agreement',s.header)
    edit(int(plan['strings']['next'],16),132,0,'wrong search helper','same pattern unit',s.strings)
    edit(0x2e36960,257,0,'wrong Debug table','Debug table layout',s.debug)
    edit(s.peers(MIME)[0],40,0,'wrong vector mask','ASCII vector',s.mime)
    edit(0x4199c50,148,0,'conflicting grow','external agreement',s.vectors)
    calling = int(plan['snapshot']['parent'],16)
    family = set(s.analogs(0x282a5e0))
    group = {x:s.same_tagless(x) for x in (SOME,TUPLE,BUF)}
    table = int(plan['snapshot']['table'],16)
    edit(group[SOME][0],21,0,'missing visitor control','visitor pair controls',
         lambda:s.visit(group,family,calling,table))
    edit(0x282a5e0,125,0,'wrong iterator unwind','external agreement',
         lambda:s.iterators(calling,family))
    edit(calling,4184,0,'broken map metadata','contiguous map and sequence',
         lambda:s.maps(calling))
    wrong = int(plan['receiver']['chosen'],16)
    swap(wrong,0,s.fd,'missing borrowed specialization','borrowed length writer',
         lambda:refine(s,plan))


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
    bodies, first = s.run()
    require(sha(canonical(first)) == FIRST, 'changed first prediction')
    plan, corrected = refine(s,first)
    require(sha(canonical(plan)) == FROZEN, 'changed receiver correction')
    print('PASS 14 whole bodies withheld',hex(fill),FIRST,FROZEN)
    original = bodies[SERIAL]
    bodies[SERIAL] = corrected
    frames = {}
    for a,tag in [(CONTAINS,'contains'),(DISPLAY,'display'),(PRINT,'print'),(FLUSH,'guard')]:
        frames[a] = ('compiler',s.obj[tag]['frame'])
    for a in (MAP,INTO,MIME,DEBUG,CONCAT):
        peers = s.peers(a)
        f = frame(image,peers[0])
        require(all(frame(image,q)==f for q in peers),'same peer unwind')
        frames[a] = ('peers',f)
    for a in (SOME,TUPLE,BUF):
        frames[a] = ('visitor tags',first['visitors'][hex(a)]['frame'])
    if fill == 0xcc:
        controls(s,plan)
    Search.refs.cache_clear()
    Search.peers.cache_clear()
    Search.analogs.cache_clear()
    return bodies, plan, first, original, frames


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
    calls = []
    sec = t.secs['.rela.dyn']
    data = t.data[sec['offset']:sec['offset']+sec['size']]
    rel = {q:v for q,kind,v in iter_unpack('<QQq',data) if kind==8}
    with (root/LEDGER/'edges.tsv').open() as f:
        for e in csv.DictReader(f, delimiter='\t'):
            if e['target'] not in set(map(hex,ROOTS)):
                continue
            a,k = int(e['start'],16),int(e['field'],16)
            require(a not in ROOTS,'separate source')
            op = instructions(md,t.body(a,t.fdes[a]['end']-a),a)[k-a]
            require(op['destination']==e['address'] and op['op']==e['instruction']
                    and op['pc']==e['pc'],'incoming reference')
            if e['slot']=='-':
                require(e['address']==e['target'],'direct address')
            else:
                require(e['slot']==e['address'] and e['binding']=='RELATIVE'
                        and rel[int(e['slot'],16)]==int(e['target'],16),'GOT address')
            calls.append(e)
    with (root/LEDGER/'slots.tsv').open() as f:
        require(not any(e['target'] in set(map(hex,ROOTS)) for e in csv.DictReader(f,delimiter='\t')),
                'unexpected ledger slot')
    require(len(calls)==19 and sum(e['slot']!='-' for e in calls)==5 and
            {int(e['target'],16) for e in calls}==set(ROOTS),'Storage ledger')
    return calls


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
    supplied = {(f['offset'],f['kind'],f['addend']) for f in fields}
    expected = set(map(tuple,compiled['fields']))
    require(supplied <= expected and all(f.get('width',4)==4 for f in fields),
            'historic fields are compiler fields')
    prelinked = sorted(k for k,kind,add in expected-supplied)
    b = bytearray(source)
    for k,kind,add in expected:
        b[k:k+4] = bytes(4)
    require(b.hex()==compiled['raw'],'old source outside all fields')
    require(all(source[k:k+4]==truth[k:k+4] for k in prelinked),'pre-existing placements')
    stats = compare(source,truth,fields)
    require(stats['relocation_qualified'],'old normalized comparison')
    return dict(path=doc['path'],sha256=sha(source),masks=fields,already_placed=prelinked,
                comparison=stats)


def compare_all(compiled, bodies, plan, first, original, frames):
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
        support = 'extent only'
        if a in frames:
            support, expectation = frames[a]
            require(expectation==f,'unwind disagreement '+key)
        before = compare(original if a==SERIAL else candidate, truth, [])
        if a == SERIAL:
            require(before['raw_equal_bytes']==330 and set(before['raw_difference_offsets'])
                    <=set(range(45,49)), 'first receiver discrepancy')
            print('RETAIN first owned-writer disagreement',key, before['raw_difference_offsets'])
        else:
            require(before==result and first['placements'][key]==plan['placements'][key],
                    'only serializer revisited')
        fields = plan['placements'][key]['assigned']
        actual = instructions(md,truth,a)
        require({k:v['destination'] for k,v in actual.items()}==
                {x['offset']:x['destination'] for x in fields},'all observed references')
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
                    and compare(alt, truth, predecessor['masks'])['relocation_qualified'] ==
                    (field['offset'] not in predecessor['already_placed']),
                    'field shift or prior mask')
            counts['displacements_rejected'] += 1
        rec = dict(id=old['id'], component=old['component'], dependency=old.get('dependency'),
                   shard=job['shard'], start=a, end=a+extent, source_offset=len(output),
                   source_length=extent, source_body_sha256=sha(candidate), target_body_sha256=sha(truth),
                   compiler_sha256=compiled[a]['sha256'], prior=predecessor, first=before, comparison=result, unwind_support=support,
                   relocations=[], placed_relocations=len(fields), surviving_relocations=0,
                   observed=list(actual.values()), frame=dict(fde=hex(t.frame(a)['fde']), **f),
                   rejected=rejected)
        rows.append(rec)
        output.extend(candidate)
        prev = predecessor['comparison']
        counts.update(windows=1, bytes=extent, prior_equal=prev['raw_equal_bytes'],
                      prior_masked=prev['relocation_bytes'], raw_equal=result['raw_equal_bytes'],
                      fields=len(fields), current_masked=0, alternatives_rejected=len(rejected),
                      first_equal=before['raw_equal_bytes'], remaining_old_fields=len(predecessor['masks']),
                      peer_frames=int(support=='peers'),visitor_frames=int(support=='visitor tags'),
                      compiler_frames=int(support=='compiler'),extent_only=int(a not in frames))
        print('PASS', key, old['component'], prev['raw_equal_bytes'], '=>', extent, 'equal',
              len(fields), 'fields', len(rejected), 'alternatives rejected', sha(candidate))
    require(counts == Counter(windows=14, bytes=4131, prior_equal=3834, prior_masked=340,
                              raw_equal=4131, first_equal=4129, fields=107, remaining_old_fields=85,
                              alternatives_rejected=553, peer_frames=5, compiler_frames=4,
                              visitor_frames=3, extent_only=2, byte_flips_rejected=4131,
                              displacements_rejected=107), 'summary drift')
    print('PASS', json.dumps(counts, sort_keys=True))
    report = dict(work_item='RE-009-i3910-link41', baseline=BASE, target_sha256=NODE,
                  summary=dict(counts), records=rows, incoming=references, prediction_sha256=FROZEN,first_prediction_sha256=FIRST,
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
        basis = 'Whole Linux #115 FDE. 14 functions withheld and compared without masks. '
        basis += {DISPLAY:'Rust UTF-8 error formatter reference and literal cross-check.',
                  SERIAL:'Borrowed writer identified after the initial owned-writer mismatch.',
                  HEADER:'Two independent encoder producers and three disjoint helper chains.',
                  CONTAINS:'Rebuilt Rust search, split co-user and residual disjoint helpers.'}.get(
                      rec['start'],'Disjoint caller, symbol or table controls.')
        current = dict(old, source=source, evidence=STUB+'comparison.json', prior_candidate=old,
                       source_kind='Rust compiler section with disjoint reference predictions',
                       boundary_basis=basis)
        del current['relocations']
        windows.append(current)
    files = ['placed.bin','prediction.json','first-prediction.json','comparison.json','compiler.json',
             'previous.json','probe.json','writer.json']
    pins = {STUB+f:sha(((args.export or HERE)/f).read_bytes() if f in files[:5]
                      else (HERE/f).read_bytes()) for f in files}
    args.propose.write_text(json.dumps(dict(windows=windows, data_windows=[], evidence_sha256=pins),
                                       indent=2, sort_keys=True)+'\n')
    print('PASS unchanged owners with nested priors', sha(args.propose.read_bytes()))


def main():
    print('node #115', NODE, 'Python', sys.version.split()[0], 'Capstone', cs.__version__)
    if args.isolated_prediction:
        require(args.export and not args.propose, 'use --export alone for isolated prediction')
        rows = json.loads((HERE/'compiler.json').read_bytes())
        compiled = {a: rows[str(a)] for a in ROOTS}
        require(sha(canonical(compiled)) == SOURCE,
                'isolated input hash')
    else:
        compiled = compiler(root)
    check_file('compiler.json', canonical(compiled))
    result = blind(compiled, 0)
    require(result == blind(compiled, 0xcc), 'redaction sensitivity')
    check_file('first-prediction.json',canonical(result[2]))
    check_file('prediction.json', canonical(result[1]))
    if args.isolated_prediction:
        print('PASS isolated predictions without previous rows or comparisons')
        return
    compare_all(compiled, *result)


if __name__ == '__main__':
    main()
