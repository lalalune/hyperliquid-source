"""RE-008 #3926. Follow the boxed RPC vector to its timeout destructor."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
q = runpy.run_path('research/work-items/RE-008-i3926-rpc-queue-5a44eb0/census.py')
g = q['g']
uw, base, require, compare, digest = (g[k] for k in ('uw', 'base', 'require', 'compare', 'digest'))
FREE, RESUME, PANIC = g['FREE'], g['RESUME'], g['PANIC']
RPC, BOX, VECTORS = q['ITEM'], q['BOX'], q['TARGETS']
CALL, TIMER, SLEEP, HANDLE = 0x5b279e0, 0x5b245b0, 0x5b1cf40, 0x5b1f940
A, B, ENTRY = 0x64dfdc8, 0x64dfdb8, 0x64dfe40
WINDOW_PREFIX = 'node115-re008-rpc-timeout-'
g['SLOTS'].update({A: 0x5ce8da0, B: 0x5ce86d0, ENTRY: 0x5ceafd0})
g['ROLES'].update({RPC: 'drop_in_place$LT$main..rpc..', CALL: 'main..Call',
                   TIMER: 'Option$LT$tokio..runtime..Timer', SLEEP: 'time..sleep..Sleep',
                   HANDLE: 'scheduler..Handle', A: '9drop_slow', B: '9drop_slow', ENTRY: 'TimerEntry'})
g['EDGES'].update({
    RPC: [CALL, CALL, CALL, A, B, TIMER, TIMER, PANIC, RESUME, SLEEP, RESUME, PANIC],
    SLEEP: [A, B, TIMER, TIMER, RESUME, PANIC],
    TIMER: [ENTRY, A, B, HANDLE, RESUME, PANIC],
    HANDLE: [A, B],
})


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    q['callers'](node, im)
    base['check_resume'](node, RESUME)
    for k in (FREE, PANIC, A, B, ENTRY):
        require(node.slots[k] == hex(g['SLOTS'][k]), 'slot')
        print('RELATIVE', hex(k), node.slots[k])
    funcs = q['functions'](path/'probe')
    linked = uw.Image((path/'probe/main').read_bytes())
    vector, = [n for n in funcs if 'drop_in_place$LT$alloc..vec..Vec' in n]
    bindings = {}
    for va in (*VECTORS, BOX, RPC, TIMER, SLEEP, HANDLE):
        name = vector if va in VECTORS else bindings[va]
        raw, row = g['measure'](node, im, funcs, linked, bindings, va, name)
        if va == RPC:
            body, record = raw, row
        addr = linked.symbols[name]
        actual = linked.body(addr, len(raw))
        fields = row['relocations']
        require(compare(actual, im.body(va), fields)['relocation_qualified'], 'link')
        for field, dest in zip(fields, row['destinations'], strict=True):
            if field['kind'] == 4 and dest != RESUME:
                require(base['destination'](actual, addr, field['offset']) == linked.symbols[bindings[dest]],
                        'linked drop')
    require(len(set(bindings.values())) == len(bindings), 'helper alias')
    obj, sec, n = funcs[bindings[CALL]]
    print('opaque call', hex(CALL), n, digest(obj.section(sec)), len(im.body(CALL)), digest(im.body(CALL)))
    longer = q['functions'](path/'longer')
    for va, offsets in [(RPC, [7, 8]), (BOX, [13, 39])]:
        name = bindings[va]
        obj, sec, n = longer[name]
        original, s, size = funcs[name]
        require(n == size and sorted(obj.relocations(sec)) == sorted(original.relocations(s)), 'shape')
        fields = [dict(offset=k, width=4, kind=v[0], addend=v[2]) for k,v in sorted(obj.relocations(sec).items())]
        bad = compare(obj.section(sec), im.body(va), fields)
        require(not bad['relocation_qualified'] and bad['non_relocation_difference_offsets'] == offsets,
                bad['non_relocation_difference_offsets'])
        print('longer', hex(va), n, digest(obj.section(sec)), offsets)
    single = q['functions'](path/'single')
    obj, sec, n = single[bindings[BOX]]
    before, after = obj.frame(sec, 0), node.frame(BOX)
    original, s, _ = funcs[bindings[BOX]]
    require(obj.section(sec) == original.section(s) and uw.differences(before, after) == ['cfa']
            and before['cfa'] == after['cfa']+bytes(4), 'last FDE')
    print('single tuple owner', n, digest(obj.section(sec)), before['cfa'].hex())
    return body, dict(target_sha256=base['SHA'], records=[record])


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row, = records
    require(row['start'] == RPC and row['end'] == RPC+257 and row['comparison']['relocation_qualified']
            and row['source_body_sha256'] == bodies_sha, 'RPC')
    window = dict(id=WINDOW_PREFIX+format(RPC, 'x'), component='consensus', target='node115',
                  label='Consensus RPC timeout future drop (0x5b0aa00)', start=RPC, end=RPC+257,
                  target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0',
                  source=dict(path=body, encoding='binary', offset=0, body_sha256=bodies_sha),
                  boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
                  relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={body: bodies_sha, report: census_sha})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    body, report = check(args.directory)
    for name, data in [('bodies.bin', body), ('census.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode())]:
        print(name, digest(data))
        if args.record:
            (HERE/name).write_bytes(data)
        else:
            require((HERE/name).read_bytes() == data, name)
