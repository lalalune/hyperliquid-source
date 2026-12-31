"""RE-008 #3926. RPC and server channel initialization landing pads."""
import argparse
import json
from pathlib import Path
import runpy

import capstone as cs

HERE = Path(__file__).resolve().parent
g = runpy.run_path('research/work-items/RE-008-i3926-forward-drop-5a3ad30/census.py')
uw, base, require, compare, digest = (g[k] for k in ('uw', 'base', 'require', 'compare', 'digest'))
FREE, RESUME, PANIC = g['FREE'], g['RESUME'], g['PANIC']
WINDOW_PREFIX = 'node115-re008-channel-init-'
TARGETS = {0x5a442b0: ('Task', 209), 0x5a444e0: ('Stored', 205)}
for va, pop, release in [(0x5a442b0, 0x5818e00, 0x5a4c620), (0x5a444e0, 0x5819590, 0x5a4e770)]:
    g['EDGES'][va] = [pop, release, FREE, RESUME, PANIC]
    g['ROLES'][pop] = 'list11Rx$LT$T$GT$3pop'
    g['ROLES'][release] = 'main..Entry$LT$T$GT$'


def callers(node, im):
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True

    def decode(a, end):
        require(im.ends[a] == end, 'caller extent')
        ins = {i.address: i for i in dis.disasm(im.body(a), a)}
        require(sum(i.size for i in ins.values()) == end-a, 'decode')
        print('caller', hex(a), hex(end))
        return ins

    def operand(i, op, dest):
        require(i.mnemonic == op, op)
        if i.operands[-1].type == cs.CS_OP_MEM:
            require(i.operands[-1].mem.base == cs.x86.X86_REG_RIP and
                    i.address+i.size+i.disp == dest, 'RIP')
        else:
            require(i.operands[-1].type == cs.CS_OP_IMM and i.operands[-1].imm == dest, 'immediate')
        print(hex(i.address), i.bytes.hex(), op, i.op_str, hex(dest))

    for owner, end, loc, slot, source, edge, target in [
        (0x2af0660, 0x2af45e1, 0x2af1d6e, 0x6448268, ('server', 83, 40), 0x2af28dd, 0x64e74b0),
        (0x4faf560, 0x4faf9c0, 0x4faf5c2, 0x649fa38, ('rpc', 101, 37), 0x4faf736, 0x5ab72c0),
    ]:
        ins = decode(owner, end)
        operand(ins[loc], 'lea', slot)
        path, x, y = source
        location = base['location'](node, slot)
        require(location == (f'node/src/consensus/{path}.rs', x, y), location)
        print(location)
        operand(ins[edge], 'call', target)
    require(im.at(0x455280, 16) == b'forwarded in msg', 'channel label')
    print('0x455280', im.at(0x455280, 16))
    for a, end, size_at, size, oom, pad, call, dst in [
        (0x5a79040, 0x5a79378, 0x5a7905f, 0x820, 0x5a792ca, 0x5a7933f, 0x5a7934a, 0x5a442b0),
        (0x5ab72c0, 0x5ab74c5, 0x5ab72e4, 0x620, 0x5ab746b, 0x5ab74a7, 0x5ab74b2, 0x5a444e0),
    ]:
        ins = decode(a, end)
        if a == 0x5a79040:
            operand(ins[0x5a791a9], 'lea', 0x455280)
        operand(ins[size_at], 'mov', size)
        operand(ins[size_at+5], 'call', 0x64df480)
        operand(ins[oom], 'call', 0x64df490)
        site, = [s for s in node.frame(a)['sites'] if s[0] <= oom-a < s[0]+s[1]]
        require(site[2:] == (pad-a, 0), 'landing pad')
        print('LSDA', site, hex(pad))
        require(ins[call-8].op_str == 'rdi, [rsp + 0x80]', 'stack owner')
        operand(ins[call], 'call', dst)


def functions(path):
    result = {}
    for file in sorted(path.glob('main.main.*.rcgu.o')):
        obj = uw.Object(file.read_bytes())
        for names, sec, pos, n in obj.functions():
            if pos == 0:
                for name in names:
                    require(name not in result, name)
                    result[name] = (obj, sec, n)
    return result


def stored_pop(node, im, linked, funcs, name):
    va = 0x5819590
    addr = linked.symbols[name]
    obj, sec, n = funcs[name]
    raw = obj.section(sec)
    target = im.body(va)
    require(n == len(target) == len(raw) == 471, 'Stored pop bounds')
    actual = linked.body(addr, n)
    rel = sorted(obj.relocations(sec).items())
    fields = [dict(offset=o, width=4, kind=t, addend=a) for o, (t, _, a) in rel]
    require([(o, t, a) for o, (t, _, a) in rel] ==
            [(126, 9, -4), (461, 2, -4), (467, 9, -4)], 'pop fields')
    for (off, (_, idx, _)), dest, role in zip(rel, [FREE, 0x64b0d50, 0x64df830],
                                              ['_rjem_sdallocx', 'anon.', 'unwrap_failed'], strict=True):
        require(role in g['symbol'](obj, idx) and im.operand(va, off) == dest, 'pop edge')
    require(node.slots[0x64df830] == '0x1680c10', 'unwrap slot')
    report = compare(raw, target, fields)
    require(report['relocation_qualified'] and compare(actual, target, fields)['relocation_qualified'],
            'pop bytes')
    require(not uw.differences(obj.frame(sec, 0), node.frame(va)) and
            not uw.differences(linked.frame(addr), node.frame(va)), 'pop frames')
    slot = base['destination'](actual, addr, 461)
    # The rebuilt pointer is named. Resolve on a private copy for location().
    from copy import copy
    view = copy(linked)
    view.slots = {slot: hex(linked.symbols[linked.slots[slot]])}
    left, right = base['location'](node, 0x64b0d50), base['location'](view, slot)
    require(left[0].endswith('/z_vendor/tokio/src/sync/mpsc/list.rs') and
            right[0].endswith('tokio-1.53.1/src/sync/mpsc/list.rs') and
            left[1:] == right[1:] == (416, 45), 'pop panic site')
    print('Stored pop supporting comparison', fields, report, 'panic paths differ, both list.rs:416:45')


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    base['check_resume'](node, RESUME)
    for slot, target in [(FREE, g['SLOTS'][FREE]), (PANIC, g['SLOTS'][PANIC]),
                         (0x64e74b0, 0x5a79040), (0x64df480, 0x6355830), (0x64df490, 0x141e251)]:
        require(node.slots[slot] == hex(target), 'slot')
        print('RELATIVE', hex(slot), hex(target))
    callers(node, im)
    funcs = functions(path/'probe')
    linked = uw.Image((path/'probe/main').read_bytes())
    controls = {k: functions(path/k) for k in ('single', 'local', 'inplace')}
    bodies, records, bindings = bytearray(), [], {}
    for va, (label, n) in TARGETS.items():
        name, = [k for k in funcs if 'ArcInner' in k and 'chan..Chan' in k and 'messages..'+label in k]
        raw, row = g['measure'](node, im, funcs, linked, bindings, va, name)
        row['source_offset'] = len(bodies)
        bodies.extend(raw)
        records.append(row)
        addr = linked.symbols[name]
        actual = linked.body(addr, n)
        require(compare(actual, im.body(va), row['relocations'])['relocation_qualified'], 'linked')
        for field, dest in zip(row['relocations'][:2], row['destinations'][:2], strict=True):
            ref = bindings[dest]
            require(base['destination'](actual, addr, field['offset']) == linked.symbols[ref], ref)
            obj, sec, length = funcs[ref]
            print('boundary', ref, length, digest(obj.section(sec)), hex(dest),
                  len(im.body(dest)), digest(im.body(dest)))
        for control, other in controls.items():
            match, = [k for k in other if k.split('.llvm.')[0] == name.split('.llvm.')[0]]
            obj, sec, length = other[match]
            data = obj.section(sec)
            if control == 'single':
                require(length == n and sorted(obj.relocations(sec)) ==
                        [x['offset'] for x in row['relocations']], name)
                bad = compare(data, im.body(va), row['relocations'])
                offsets = [35, 66] if label == 'Task' else [66, 67]
                require(bad['non_relocation_difference_offsets'] == offsets, 'single')
                print('single', length, digest(data), offsets)
            else:
                require(length == (196 if label == 'Task' else 194), control)
                print(control, length, digest(data), uw.differences(obj.frame(sec, 0), node.frame(va)))
    stored_pop(node, im, linked, funcs, bindings[0x5819590])
    require(len(set(bindings.values())) == len(bindings), 'distinct bindings')
    return bytes(bodies), dict(target_sha256=base['SHA'], records=records)


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    windows = []
    for i, (row, (va, (label, n))) in enumerate(zip(records, TARGETS.items(), strict=True)):
        require(row['start'] == va and row['end'] == va+n and row['comparison']['relocation_qualified'], label)
        windows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), component='consensus', target='node115',
                            label=f'Consensus channel initialization ArcInner cleanup ({label})', start=va, end=va+n,
                            target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0',
                            source=dict(path=body, encoding='binary', offset=row['source_offset'],
                                        body_sha256=row['source_body_sha256']),
                            boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
                            relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={body: bodies_sha, report: census_sha})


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
