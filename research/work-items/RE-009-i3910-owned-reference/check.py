"""Check the new Rust producers and the four unchanged #3910 classifier records."""
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
WI = Path.cwd() / "research/work-items"
REF = WI / "RE-009-i3910-storage-reference-check"
ORIG = WI / "RE-009-i3910-owned-placement"
sys.path.insert(0, str(REF))
from verify import check as check_record, summary
import refs

sys.path.insert(0, str(ORIG))
from compiler import check, digest, word
from items import items
from locate import CODE, SHA, Outside, dispatch, file_offset, helpers, instruction_fields, parse_image
from registration import REG, RELEASE, STRICT, incoming, registry_code, registry_data, select_guard
from roles import role
from unwind import place_frames

STARTS = list(CODE | REG)
LABELS = {
    0x16961b0: 'OwnedDbDir3new',
    0x1696780: 'ArcInner$LT$db..owned_db_home..OwnedDbDir',
    0x57c4420: '3hub7new_hub',
    0x57c6530: '9OwnedHome4open',
}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def demand_failure(fn, *args):
    try:
        fn(*args)
    except (ValueError, AssertionError, SystemExit):
        return
    raise ValueError('control accepted')


def meaning(index, rel):
    # The earlier packet used Singleton for this role. These three references
    # are in one compiler build with the actual Registration implementation.
    special = {
        (0, 450): (9, 'Registration6strict', 'acquire'),
        (8, 52): (9, 'base..Registration$u20$as$u20$core..ops..drop..Drop$GT$4drop', 'release'),
        (8, 188): (4, 'drop_in_place$LT$base..Registration$GT$', 'registration_drop'),
    }
    pair = index, rel['offset']
    if pair in special:
        kind, token, key = special[pair]
        check(rel['kind'] == kind and token in rel['symbol'], 'registration binding')
        return key
    return role(index, rel)


def bind(row, start, code, slots, data):
    """Predict all fields from ET_REL and the disjoint roles before reading a target instruction."""
    raw = bytes.fromhex(row['text'])
    check(LABELS[start] in row['symbol'] and row['linked'] is False, 'producer')
    check(len(raw) == CODE[start] and digest(raw) == row['sha256'], 'producer length or digest')
    decoded = {at-start: ins for at, _, ins in instruction_fields(raw, start)}
    check(sorted(decoded) == [r['offset'] for r in row['relas']], 'missing RELA')
    plan = []
    built = bytearray(raw)
    for rel in row['relas']:
        p, k, add = rel['offset'], rel['kind'], rel['addend']
        check(word(raw, p) == 0 and k in (2,4,9), 'unlinked x86-64 relocation')
        check((decoded[p].bytes[0] == 0xe8) == (k == 4), 'PLT32 role')
        key = meaning(STARTS.index(start), rel)
        if k == 9:
            namespace, addresses = 'got', slots
        elif key in code:
            namespace, addresses = 'code', code
        else:
            namespace, addresses = 'data', data
        dest = addresses[key] + add + 4
        struct.pack_into('<i', built, p, dest - start - p - 4)
        plan.append((p, k, add, namespace + '.' + key, dest))
    check([(at-start, dest) for at, dest, _ in instruction_fields(bytes(built), start)]
          == [(r[0], r[-1]) for r in plan], 'post-placement decode')
    return bytes(built), plan


def predict(objects):
    raw, elf, frames = parse_image()
    check(digest(raw) == SHA == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
          'node #115 artifact')
    image = Outside(raw, elf, frames, extra={STRICT:REG[STRICT], RELEASE:REG[RELEASE]})
    for a in LABELS:
        demand_failure(image.read, a, CODE[a])
    guard = select_guard(image)
    code = helpers(image) | {'guard':guard}
    registry_code(image, code)
    slots = dispatch(image, code)
    data = items(image, code, slots)
    registry_data(image, code, slots, data)
    incoming(image, code)
    print('Disjoint evidence', len(code), 'code', len(slots), 'slots', len(data), 'data')
    print('Cells', hex(data['mode']), 'mode', hex(slots['static_config']), 'GOT ->',
          hex(image.dynamic[slots['static_config']]), 'config')
    print('Registration', hex(image.dynamic[slots['acquire']]), hex(image.dynamic[slots['release']]))
    check(set(objects) == set(map(hex, LABELS)), 'object coverage')
    # Unchanged producers supply the other members of the packed frame groups,
    # including the preceding EVM owner. Replace all four measured producers.
    rows = read(ORIG/'objects.json') + read(ORIG/'registry.json')
    plans = {}
    for a in LABELS:
        row = objects[hex(a)]
        rows[STARTS.index(a)] = row
        plans[a] = bind(row, a, code, slots, data)
    frames = place_frames(image, code, rows, STARTS)
    # A nearby similarly shaped registration slot, a 24-byte cell adjustment,
    # and swapping the directory and cache Arc slots must change the result.
    for a, changes, items_changed in (
            (0x16961b0, {'acquire': slots['release']}, {}),
            (0x1696780, {'release': slots['acquire']}, {}),
            (0x1696780, {}, {'mode': data['mode']+24}),
            (0x57c4420, {'static_config': slots['static_config']+8}, {}),
            (0x57c6530, {'dir_arc_release': slots['cache_arc_release']}, {})):
        variant = bind(objects[hex(a)], a, code, slots | changes, data | items_changed)
        check(variant[0] != plans[a][0], 'bad binding unaffected')
    return raw, image, plans, frames


def compare(raw, image, plans, frames, objects):
    lines = ['start\tfield\tkind\taddend\trole\tinstruction_reference\tclass\tresolved']
    records = read(HERE/'records.json')
    target = refs.Target()
    check([r['start'] for r in records] == list(map(hex,LABELS)), 'record order')
    counts = {'destination':0, 'byte':0, 'truncation':0, 'frame':0, 'field':0}
    for row in records:
        check_record(target, row)
        a = int(row['start'],16)
        prod = objects[row['start']]
        body, plan = plans[a]
        check(prod['sha256'] == row['sha256'] and refs.plain(prod['symbol']) == row['symbol'],
              'record not from this ET_REL')
        at = file_offset(image.segments, a, len(body))
        actual = raw[at:at+len(body)]
        check(body == actual, 'placed text')
        check(body[:-1] != actual, 'truncation')
        counts['truncation'] += 1
        mutant = bytearray(body)
        for pos in range(len(body)):
            mutant[pos] ^= 1
            check(mutant != actual, 'accepted body mutation')
            counts['byte'] += 1
            mutant[pos] ^= 1
        for ix, (entry, rel, field) in enumerate(zip(plan, prod['relas'], row['fields'], strict=True)):
            p, k, add, key, dest = entry
            check((field['offset'],field['kind']) == (p,k), 'RELA identity')
            # The reference comparator absorbs the section addend into
            # its slice for the checkpoint and null-handle interior strings.
            interior = (a,p) in ((0x16961b0,203),(0x57c6530,1974))
            check(field['delta'] == (0 if interior else add+4), 'logical addend')
            check(a + p + 4 + word(actual,p) == dest, 'predicted operand')
            ref = field['compiled']
            for label in ('function', 'undefined', 'cell'):
                if label in ref:
                    check(ref[label] in rel['symbol'], 'producer name')
            if 'location' in ref and 'table' in rel:
                check(struct.unpack('<II',bytes.fromhex(rel['table'])[16:]) ==
                      tuple(ref['location'][1:]), 'source coordinate')
            lines.append('\t'.join(map(str,(hex(a),hex(p),k,add,key,hex(dest),field['class'],field['to']))))
            bad = deepcopy(row)
            bad['fields'][ix]['to'] = 'missing'
            demand_failure(check_record, target, bad)
            counts['destination'] += 1
        bad = deepcopy(row)
        bad['fields'].pop()
        demand_failure(check_record, target, bad)
        counts['field'] += 1
        report = frames[a]
        for kind in ('cie','fde','lsda'):
            b = bytes.fromhex(report[kind])
            va = report[kind + '_va']
            check(va == image.frames[a][kind] and image.read(va,len(b)) == b, 'placed ' + kind)
            check(image.read(va,len(b)) != bytes([b[0]^1]) + b[1:], 'accepted corrupt ' + kind)
            counts['frame'] += 1
        print(hex(a), 'raw', sum(x==y for x,y in zip(bytes.fromhex(prod['text']),actual)),
              'placed',len(actual),'RELA',len(plan),'CIE/FDE/LSDA',
              *[len(report[k])//2 for k in ('cie','fde','lsda')])
    print(summary(records))
    print('Rejected corruptions',counts,'and 5 binding substitutions')
    print('Chain',chaincheck(target, records))
    controls(target, records)
    alternative(target, records, objects)
    return '\n'.join(lines)+'\n'


def chaincheck(target, records):
    chain = read(HERE/'chain.json')
    check([r['start'] for r in chain] == ['0x5168300','0x5b80150'], 'chain')
    for row in chain:
        check_record(target,row)
        check(all(f['class'] in refs.SAME for f in row['fields']), 'collector helper')
    hub, = [r for r in records if r['start'] == '0x57c4420']
    for parent, child in ((hub,chain[0]),(chain[0],chain[1]),(chain[1],records[0])):
        edge, = [f for f in parent['fields'] if f['to'] == child['start']]
        ref = edge['compiled']
        check((ref['size'],ref['sha256'],ref['function']) ==
              (child['bytes'],child['sha256'],child['symbol']), 'same collector chain')
    return summary(chain)


def controls(target, records):
    groups = read(HERE/'controls.json')
    for group in groups.values():
        for row in group:
            check_record(target, row)
    def failures(name):
        return [(r['start'], f['offset']) for r in groups[name] for f in r['fields']
                if f['class'] not in refs.SAME+('cell',)]
    for name in ('registration','pie'):
        check(failures(name) == [('0x16961b0',450),('0x1696780',52)], name)
    for name in ('craw','hs4'):
        check(failures(name) == [('0x57c4420',252)], name)
    check(not failures('hb5') and failures('hb5-chain') == [('0x5168300',20)],'nested regression')
    check(len(failures('corebase')) == 7 and len(failures('o2u')) == 4, 'open baseline')
    check(failures('open2') == failures('open2i') and ('0x57c6530',780) in failures('open2'),
          'Vec regression')
    check(failures('o2u') == failures('o2i'), 'checked dependencies')
    check(failures('o-cold50') == failures('o2i'), 'threshold 50')
    check([off for _,off in failures('o-cold51')] ==
          [1480,1762,2048,2125,2206,2414,2477,2822], 'six Options drop regressions')
    check(failures('o-nodse') == failures('o2i'), 'DSE control')
    def field(group, offset):
        row, = groups[group]
        return next(f for f in row['fields'] if f['offset'] == offset)
    check(field('o-cold51',1868)['class'] == field('o-cold51',2438)['class'] == 'code',
          'I/O drop control')
    check(field('o-nodse',2048)['compiled']['size'] == 938, 'wrong equal-size control')
    print('Replayed negative/alternative Rust builds', len(groups), 'groups')
    for r in records:
        for f in r['fields']:
            if f['class'] not in refs.SAME:
                print('Residual', r['start'], hex(f['offset']), f['class'], f['to'],
                      f['compiled'].get('size', 'cell'))


def alternative(target, records, objects):
    trace = read(HERE/'trace.json')
    drops = read(HERE/'drops.json')
    check([r['start'] for r in drops] == ['0x51df460', '0x57e1970'], 'drop coverage')
    for r in drops:
        check_record(target,r)
        check(all(f['class'] in refs.SAME for f in r['fields']), 'drop control')
    check(len(trace) == 4, 'wrong alternative path')
    def named(piece):
        name, = [n for n in trace if piece in n]
        return name
    def edge(parent, child, expected):
        row = trace[parent]
        raw = bytes.fromhex(row['text'])
        calls = [p for p,k,add,n in row['fields'] if k == 4 and add == -4 and n == child]
        check(calls == expected and all(raw[p-1] == 0xe8 for p in calls), 'alternative call')
    for key,row in trace.items():
        raw = bytes.fromhex(row['text'])
        check(digest(raw) == row['sha256'] and all(word(raw,p)==0 for p,_,_,_ in row['fields']),
              'alternative unlinked object')
    caller, middle = named('9OwnedHome4open'), named('7open_cf17h')
    check(len(trace[caller]['text']) == 1147*2 and len(trace[middle]['text']) == 6343*2,
          'alternative extents')
    selected = objects['0x57c6530']
    check(caller == selected['symbol'], 'alternative compiler caller identity')
    edge(caller, middle, [0x223])
    for drop, offsets in zip(drops, ([0x1437],[0x52a,0x1617]), strict=True):
        child = named(drop['symbol'])
        edge(middle, child, offsets)
        check(trace[child]['sha256'] == drop['sha256'] and
              [p for p,_,_,_ in trace[child]['fields']] == [f['offset'] for f in drop['fields']],
              'compiler control identity')
        old = [f for f in records[-1]['fields'] if f['to'] == drop['start']]
        labels = {r['offset']: r['symbol'].removeprefix('.text.').split('.llvm.')[0]
                  for r in selected['relas']}
        check(all(labels[f['offset']] == child for f in old), 'different Rust symbol')
        check(len(old)==2 and all(f['class'] == 'other' and f['compiled']['sha256'] != drop['sha256']
                                  for f in old), 'merged incompatible callers')
    print('Separate 1147 -> 6343 B control', summary(drops))
    wrong = read(HERE/'glue.json')['0x57c6530']
    good, bad = (bytes.fromhex(x['text']) for x in (selected, wrong))
    census = lambda x: [(r['offset'],r['kind'],r['addend']) for r in x['relas']]
    check(digest(bad) == wrong['sha256'] and len(good) == len(bad) and
          census(selected) == census(wrong), 'equal length and RELAs')
    hits = [i for i,(x,y) in enumerate(zip(good,bad)) if x != y]
    check(hits == [0x747,0x981] and all((good[i],bad[i]) == (0x8b,0x8d) for i in hits),
          'by-reference drop control')
    changed = deepcopy(records[-1])
    changed['sha256'] = wrong['sha256']
    demand_failure(check_record, target, changed)
    print('Rejected 2948 B by-reference drop at 0x747 and 0x981')


def main():
    objects = read(HERE/'objects.json')
    raw, image, plans, frames = predict(objects)
    report = compare(raw, image, plans, frames, objects)
    if sys.argv[1:] == ['--emit']:
        (HERE/'bindings.tsv').write_text(report, encoding="utf-8")
    else:
        check(sys.argv[1:] == [], 'unknown argument')
        check(report == (HERE/'bindings.tsv').read_text(encoding="utf-8"), 'binding list')
    print('OK', SHA)


if __name__ == '__main__':
    main()
