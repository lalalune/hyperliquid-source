"""RE-008 #3926. Static comparison of two nested RPC cleanup functions."""
import argparse
import json
from pathlib import Path
import runpy

import capstone as cs

HERE = Path(__file__).resolve().parent
g = runpy.run_path('research/work-items/RE-008-i3926-forward-drop-5a3ad30/census.py')
uw, base, require, compare, digest = (g[k] for k in ('uw', 'base', 'require', 'compare', 'digest'))
FREE, RESUME = g['FREE'], g['RESUME']
OUTER, STAGE = 0x5a41550, 0x5a43ad0
FIRST, INNER, LAST = 0x5a5b2e0, 0x5a47f20, 0x5a45960
TARGETS = {OUTER: ('outer', 249), STAGE: ('stage', 176)}
WINDOW_PREFIX = 'node115-re008-rpc-drop-'
g['ROLES'].update({FIRST: 'main..First', INNER: 'main..Inner', LAST: 'main..Last'})
g['EDGES'].update({
    OUTER: [LAST, INNER, FREE, FREE, FIRST, RESUME, FREE, FREE, RESUME],
    STAGE: [INNER, FREE, FREE, RESUME, FREE, FREE, RESUME],
})


def caller(node, im):
    start = 0x59f73d0
    require(im.ends[start] == 0x59f988b, 'RPC caller FDE')
    code = im.body(start)
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    calls = {}
    ins = {i.address: i for i in dis.disasm(code, start)}
    require(sum(i.size for i in ins.values()) == len(code), 'incomplete disassembly')
    for a, i in ins.items():
        if i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            if dest in (*TARGETS, FIRST, INNER, LAST):
                calls[a] = dest
                print(hex(a), i.bytes.hex(), 'call', hex(dest))
    require(calls == {0x59f7c50: FIRST, 0x59f7f3e: INNER, 0x59f8737: LAST, 0x59f8791: OUTER,
                      0x59f9440: LAST, 0x59f94f1: STAGE, 0x59f95b8: FIRST,
                      0x59f96c0: LAST, 0x59f96dd: OUTER}, 'caller edges')
    for a, slot, file, line, col in [(0x59f7aa3, 0x64b9080, 'network', 207, 38),
                                     (0x59f9188, 0x64b8d20, 'rpc', 244, 115)]:
        i = ins[a]
        require(i.mnemonic == 'lea' and i.operands[1].mem.base == cs.x86.X86_REG_RIP
                and a+i.size+i.disp == slot, 'source reference')
        loc = base['location'](node, slot)
        require(loc == (f'node/src/consensus/{file}.rs', line, col), loc)
        print(hex(a), i.bytes.hex(), hex(slot), loc)


def functions(path):
    obj = uw.Object((path/'main.o').read_bytes())
    return {name: (obj, sec, n) for names, sec, pos, n in obj.functions() if pos == 0
            for name in names}


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    caller(node, im)
    base['check_resume'](node, RESUME)
    require(node.slots[FREE] == '0x635de30', 'free')
    print('RELATIVE', hex(FREE), node.slots[FREE])
    funcs = functions(path/'probe')
    local = uw.Image((path/'probe/main').read_bytes())
    plain, longer = functions(path/'default'), functions(path/'longer')
    bindings, bodies, records = {}, bytearray(), []
    for va, (label, size) in TARGETS.items():
        name, = [n for n in funcs if f'drop_in_place$LT$main..{label}..' in n]
        raw, row = g['measure'](node, im, funcs, local, bindings, va, name)
        require(len(raw) == size, 'extent')
        actual = local.body(local.symbols[name], size)
        require(compare(actual, im.body(va), row['relocations'])['relocation_qualified'], 'linked')
        for field, dest in zip(row['relocations'], row['destinations'], strict=True):
            if dest in (FIRST, INNER, LAST):
                linked = base['destination'](actual, local.symbols[name], field['offset'])
                require(linked == local.symbols[bindings[dest]], 'local helper')
        row['source_offset'] = len(bodies)
        records.append(row)
        bodies.extend(raw)
        obj, sec, n = plain[name]
        require(n == (56 if va == OUTER else 176), 'inline control')
        print('default', label, n, digest(obj.section(sec)))
        obj, sec, n = longer[name]
        fields = row['relocations']
        require(n == size and sorted(obj.relocations(sec)) == [f['offset'] for f in fields], 'longer')
        bad = compare(obj.section(sec), im.body(va), fields)
        require(not bad['relocation_qualified'] and bad['non_relocation_difference_offsets']
                == [72 if va == OUTER else 24], 'saved state control')
        print('longer', label, n, digest(obj.section(sec)), bad['non_relocation_difference_offsets'])
    obj, sec, n = functions(path/'single')[records[1]['symbol']]
    before = obj.frame(sec, 0)
    after = node.frame(STAGE)
    require(obj.section(sec) == bodies[249:] and uw.differences(before, after) == ['cfa']
            and before['cfa'] == after['cfa']+bytes(4), 'last FDE control')
    print('without tuple owner', n, digest(obj.section(sec)), before['cfa'].hex())
    transport = Path('research/work-items/RE-012-i3911-transport-bound-relocations/placed.bin')
    connect = Path('research/work-items/RE-012-node115-client-deadlines/reconnect-drop-placement/placed.bin')
    for dest, archive, offset in [(FIRST, connect, 0), (INNER, transport, 12651),
                                  (LAST, transport, 13556)]:
        body = im.body(dest)
        require(archive.read_bytes()[offset:offset+len(body)] == body, 'transport evidence')
        print('independent RE-012 placement', hex(dest), archive, offset)
        obj, sec, n = funcs[bindings[dest]]
        print('opaque', hex(dest), n, digest(obj.section(sec)), len(im.body(dest)), digest(im.body(dest)))
    return bytes(bodies), dict(target_sha256=base['SHA'], records=records)


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    windows = []
    for i, (row, (va, (label, n))) in enumerate(zip(records, TARGETS.items(), strict=True)):
        require(row['start'] == va and row['end'] == va+n and row['comparison']['relocation_qualified'], label)
        windows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), component='consensus', target='node115',
                            label=f'Consensus RPC nested future drop ({label})', start=va, end=va+n,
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
