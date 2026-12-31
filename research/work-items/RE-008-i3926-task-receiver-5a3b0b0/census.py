"""RE-008 #3926. Task receiver shutdown on the in_msg forwarding path."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
fw = runpy.run_path('research/work-items/RE-008-i3926-in-msg-drop-5a5ba50/census.py')
g, uw, base, require, compare, digest = (fw[k] for k in ('g', 'uw', 'base', 'require', 'compare', 'digest'))
init = fw['rpc']['init']
FREE, RESUME, PANIC, CHAN = (g[k] for k in ('FREE', 'RESUME', 'PANIC', 'CHAN'))
WINDOW_PREFIX = 'node115-re008-task-receiver-'
BUILD, POP, TASK, GUARD = 0x5a3b0b0, 0x5818e00, 0x5a4c620, 0x5a47090
NOTIFY, LOCK, ABORT = 0x64e01e8, 0x64e01f8, 0x64e02e8
g['SLOTS'][ABORT] = 0x5c9b050
g['ROLES'].update({TASK: 'drop_in_place$LT$messages..Task', GUARD: 'Guard$LT$messages..Task',
                   ABORT: 'process5abort'})
g['EDGES'][BUILD] = [NOTIFY, POP, TASK, POP, TASK, CHAN, ABORT, LOCK, GUARD, CHAN, RESUME, PANIC, PANIC]


def task_pop(node, im, linked, funcs, name):
    va = POP
    addr = linked.symbols[name]
    obj, sec, n = funcs[name]
    raw = obj.section(sec)
    target = im.body(va)
    require(n == len(target) == len(raw) == 510, 'Task pop bounds')
    actual = linked.body(addr, n)
    rel = sorted(obj.relocations(sec).items())
    fields = [dict(offset=o, width=4, kind=t, addend=a) for o, (t, _, a) in rel]
    require([(o, t, a) for o, (t, _, a) in rel] ==
            [(126, 9, -4), (500, 2, -4), (506, 9, -4)], 'pop fields')
    for (off, (_, idx, _)), dest, role in zip(rel, [FREE, 0x64b0d50, 0x64df830],
                                              ['_rjem_sdallocx', 'anon.', 'unwrap_failed'], strict=True):
        require(role in g['symbol'](obj, idx) and im.operand(va, off) == dest, 'pop edge')
    require(node.slots[0x64df830] == '0x1680c10', 'unwrap slot')
    report = compare(raw, target, fields)
    require(report['relocation_qualified'] and compare(actual, target, fields)['relocation_qualified'],
            'pop bytes')
    require(not uw.differences(obj.frame(sec, 0), node.frame(va)) and
            not uw.differences(linked.frame(addr), node.frame(va)), 'pop frames')
    slot = base['destination'](actual, addr, 500)
    # The rebuilt pointer is named. Resolve on a private copy for location().
    from copy import copy
    view = copy(linked)
    view.slots = {slot: hex(linked.symbols[linked.slots[slot]])}
    left, right = base['location'](node, 0x64b0d50), base['location'](view, slot)
    require(left[0].endswith('/z_vendor/tokio/src/sync/mpsc/list.rs') and
            right[0].endswith('tokio-1.53.1/src/sync/mpsc/list.rs') and
            left[1:] == right[1:] == (416, 45), 'pop panic site')
    print('Task pop supporting comparison', fields, report, 'panic paths differ, both list.rs:416:45')


def receiver(path):
    funcs = init['functions'](path)
    name, = [k for k in funcs if 'UnboundedReceiver$LT$messages..Task' in k and
             'drop_in_place$LT$tokio..sync..mpsc..unbounded' in k]
    return funcs, name


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    fw['owner'](node, im)
    for owner, ins in [(fw['BUILD'], 0x5a5ba57), (fw['CTOR'], 0x5a79328)]:
        require(im.at(ins, 1) == b'\xe8' and im.operand(owner, ins+1-owner) == BUILD, 'incoming call')
        print(hex(owner), hex(ins), 'call', hex(BUILD))
    for slot in [FREE, NOTIFY, LOCK, ABORT, CHAN, PANIC]:
        require(node.slots[slot] == hex(g['SLOTS'][slot]), 'slot')
        print('RELATIVE', hex(slot), node.slots[slot])
    funcs, name = receiver(path/'probe')
    linked = uw.Image((path/'probe/main').read_bytes())
    bindings = {}
    raw, row = g['measure'](node, im, funcs, linked, bindings, BUILD, name)
    addr = linked.symbols[name]
    actual = linked.body(addr, len(raw))
    require(compare(actual, im.body(BUILD), row['relocations'])['relocation_qualified'], 'linked')
    for field, dest in zip(row['relocations'], row['destinations'], strict=True):
        if dest in (POP, TASK, GUARD):
            require(base['destination'](actual, addr, field['offset']) == linked.symbols[bindings[dest]],
                    bindings[dest])
    for va in (TASK, GUARD):
        ref = bindings[va]
        obj, sec, length = funcs[ref]
        print('boundary', ref, length, digest(obj.section(sec)), hex(va), len(im.body(va)), digest(im.body(va)))
    task_pop(node, im, linked, funcs, bindings[POP])
    for kind, size in [('rotate', 528), ('separate', 80)]:
        other, sym = receiver(path/kind)
        obj, sec, n = other[sym]
        require(n == size, kind)
        rel = sorted(obj.relocations(sec).items())
        symbols = [g['symbol'](obj, i) for _, (_, i, _) in rel]
        pops = sum(g['ROLES'][POP] in s for s in symbols)
        print(kind, n, digest(obj.section(sec)), 'pops', pops, [o for o, _ in rel],
              uw.differences(obj.frame(sec, 0), node.frame(BUILD)))
        if kind == 'separate':
            require(pops == 0 and 'chan..Rx' in symbols[0], 'outlined')
        else:
            require(pops > 2, 'rotation')
    return raw, dict(target_sha256=base['SHA'], records=[row])


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row, = records
    require(row['start'] == BUILD and row['end'] == BUILD+482 and row['comparison']['relocation_qualified']
            and row['source_body_sha256'] == bodies_sha, 'RPC')
    window = dict(id=WINDOW_PREFIX+format(BUILD, 'x'), component='consensus', target='node115',
                  label='Consensus Task receiver shutdown (0x5a3b0b0)', start=BUILD, end=BUILD+482,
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
