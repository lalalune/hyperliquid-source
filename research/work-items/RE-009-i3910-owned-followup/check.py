"""Replay the independent placement and prove which code the selected link calls."""
from copy import deepcopy
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
BASE = Path.cwd() / 'research/work-items/RE-009-i3910-owned-reference'
sys.path.insert(0, str(BASE))
import check as previous
from check import check, check_record, demand_failure, digest, file_offset, read, refs, summary, word

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START = 0x57c6530
IO = 0x57e1970
ITER = 0x51df460
SITES = {IO: (0x74c, 0x986), ITER: (0x800, 0x84d)}


def other(row):
    return [f['offset'] for f in row['fields'] if f['class'] not in refs.SAME]


def identity(row):
    return (row['start'], row['bytes'], row['sha256'],
            [(f['offset'], f['kind'], f['delta'], f['to']) for f in row['fields']])


def predict(obj):
    # Preserve the unmodified producers of the other members of the frame groups.
    others = read(BASE/'objects.json')
    others[hex(START)] = obj
    raw, image, plans, frames = previous.predict(others)
    check(digest(raw) == NODE, 'node #115')
    placed, plan = plans[START]
    pos = file_offset(image.segments, START, len(placed))
    actual = raw[pos:pos+len(placed)]
    check(placed == actual and len(placed) == 2948, 'exact caller')
    frame = frames[START]
    for kind in ('cie', 'fde', 'lsda'):
        content = bytes.fromhex(frame[kind])
        va = frame[kind+'_va']
        check(va == image.frames[START][kind] and content == image.read(va, len(content)), kind)
        check(bytes([content[0]^1]) + content[1:] != image.read(va, len(content)), 'bad frame')
    print('Disjoint placement', hex(START), len(placed), 'bytes,',len(plan),'fields, CIE/FDE/LSDA',
          *[len(frame[k])//2 for k in ('cie','fde','lsda')])
    return placed, plan


def link(nodes, obj, caller, drop):
    # Whole ET_REL records are compared before inspecting the final link edges.
    parent = obj['symbol']
    check(len(nodes) == 3 and parent in nodes, 'capture coverage')
    root = nodes[parent]
    check((root['text'], root['sha256']) == (obj['text'], obj['sha256']), 'parent code')
    check(root['fields'] == [[r['offset'], r['kind'], r['addend'],
                              r['symbol'].removeprefix('.text.')] for r in obj['relas']], 'root RELAs')
    for entry in nodes.values():
        text, linked = bytes.fromhex(entry['text']), bytearray.fromhex(entry['linked'])
        check(len(linked) == len(text) and digest(text) == entry['sha256'], 'body hash')
        end = 0
        for at, kind, add, label in entry['fields']:
            check(end <= at <= len(text)-4 and word(text, at) == 0, 'field range')
            end = at+4
            linked[at:end] = bytes(4)
        check(linked == text, 'link changed an opcode')
    code = bytes.fromhex(root['linked'])
    fields = {f['offset']: f for f in caller['fields']}
    for callee, needle in ((IO, 'io..error..Error$GT$17h'), (ITER, '10dying_next17h')):
        name, = [n for n in nodes if needle in n]
        child = nodes[name]
        incoming = [(p,k,a) for p,k,a,label in root['fields'] if label == name]
        check(incoming == [(p,4,-4) for p in SITES[callee]], 'direct ET_REL edges')
        for p in SITES[callee]:
            check(code[p-1] == 0xe8 and root['address']+p+4+word(code,p) == child['address'],
                  'linked rel32 destination')
            field = fields[p]
            ref = field['compiled']
            check(field['to'] == hex(callee) and ref['function'] == refs.plain(name),
                  'call classification')
            check(ref['sha256'] == child['sha256'] and ref['size']*2 == len(child['text'])
                  and ref['fields'] == [x[0] for x in child['fields']], 'callee from selected link')
        if callee == IO:
            check(drop['sha256'] == child['sha256'] and drop['bytes'] == 206
                  and drop['symbol'] == refs.plain(name), 'drop shape')
            check(child['fields'] == [[f['offset'],f['kind'],f['delta']-4,f['compiled']['undefined']]
                                      for f in drop['fields']], 'drop RELAs and names')
        else:
            check(len(child['text']) == 2*922, 'preserve the failed iterator')


def main():
    obj = read(HERE/'objects.json')[hex(START)]
    placed, plan = predict(obj)
    target = refs.Target()
    caller, = read(HERE/'records.json')
    drop, = read(HERE/'drops.json')
    old, = [row for row in read(BASE/'records.json') if row['start'] == hex(START)]
    for row in (old, caller, drop):
        check_record(target, row)
    check(old['bytes'] == len(placed) and identity(old) == identity(caller)
          and obj['sha256'] == caller['sha256'] and caller['symbol'] == refs.plain(obj['symbol']),
          'caller, offsets, kinds, deltas and destinations preserved')
    check(other(old) == sorted(SITES[IO]+SITES[ITER]) and other(caller) == list(SITES[ITER]),
          'gain without a regression')
    check(drop['start'] == hex(IO) and not other(drop), 'all drop references')
    check(target.elf.fdes[ITER]['end'] - ITER == 938, 'target iterator extent')
    print('Prior',summary([old]))
    print('Chosen',summary([caller]))
    print('Direct I/O cleanup',summary([drop]))
    nodes = read(HERE/'calls.json')['nodes']
    link(nodes, obj, caller, drop)
    print('Four direct edges at',*(hex(p) for p in sorted(SITES[IO]+SITES[ITER])))
    cases = read(HERE/'controls.json')
    wanted = {'together': other(old), 'hub':[0x30c]+other(caller),
              'metadata':other(caller), 'graph':other(caller)}
    check(set(cases) == set(wanted), 'control keys')
    for name, (candidate,) in cases.items():
        check_record(target, candidate)
        check(identity(candidate) == identity(caller) and other(candidate) == wanted[name],
              'wrong regression in ' + name)
        print(name,summary([candidate]))
    for f, rel, (at, kind, add, role, dest) in zip(caller['fields'],obj['relas'],plan,strict=True):
        check((f['offset'],f['kind']) == (at,kind) and f['delta'] == (0 if at == 0x7b6 else add+4)
              and START+at+4+word(placed,at) == dest, 'placed field')
        for key in ('function','undefined','cell'):
            if key in f['compiled']:
                check(f['compiled'][key] in rel['symbol'], 'unlinked symbol')
    for row in (caller, drop):
        for i in range(len(row['fields'])):
            bad = deepcopy(row)
            bad['fields'][i]['to'] = 'wrong'
            demand_failure(check_record, target, bad)
        bad = deepcopy(row)
        bad['fields'].pop()
        demand_failure(check_record, target, bad)
        bad = deepcopy(row)
        bad['sha256'] = '0'*64
        demand_failure(check_record, target, bad)
    for p in sorted(SITES[IO]+SITES[ITER]):
        bad = deepcopy(nodes)
        root = bad[obj['symbol']]
        buf = bytearray.fromhex(root['linked'])
        buf[p] ^= 1
        root['linked'] = buf.hex()
        demand_failure(link, bad, obj, caller, drop)
    # Restore the previous 170-byte callee at a 206-byte site, then claim equality.
    bad = deepcopy(caller)
    ix, = [i for i,f in enumerate(bad['fields']) if f['offset'] == SITES[IO][0]]
    bad['fields'][ix]['compiled'] = old['fields'][ix]['compiled']
    demand_failure(check_record, target, bad)
    demand_failure(link, nodes, obj, bad, drop)
    print('Rejected 95 changed destinations, two dropped fields, two code hashes,',
          'four linked displacements, three frame changes and the stale cleanup')
    print('Remaining iterator',hex(ITER),'922 vs 938 bytes')
    print('OK', NODE)


if __name__ == '__main__':
    main()
