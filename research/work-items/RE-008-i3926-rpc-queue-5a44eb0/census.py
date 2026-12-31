"""Static RE-008 #3926 comparison. One Vec<Box<_>> body, three placements."""
import argparse
import json
from pathlib import Path
import runpy

import capstone as cs

HERE = Path(__file__).resolve().parent
g = runpy.run_path('research/work-items/RE-008-i3926-forward-drop-5a3ad30/census.py')
uw, base, require, compare, digest = (g[k] for k in ('uw', 'base', 'require', 'compare', 'digest'))
FREE, RESUME, PANIC = g['FREE'], g['RESUME'], g['PANIC']
ITEM, BOX = 0x5b0aa00, 0x5b133d0
TARGETS = (0x594ea90, 0x5a44eb0, 0x5b15ac0)
WINDOW_PREFIX = 'node115-re008-rpc-queue-'
g['ROLES'].update({ITEM: 'main..Pending', BOX: 'drop_in_place$LT$alloc..boxed..Box'})
g['EDGES'][BOX] = [ITEM, FREE, FREE, RESUME]
for va in TARGETS:
    g['EDGES'][va] = [FREE, ITEM, FREE, FREE, BOX, FREE, RESUME, PANIC]


def callers(node, im):
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    for start, end, edges in [
        (0x5a79730, 0x5a7b155, {0x5a7a262: 0x5b311b0, 0x5a7a2c4: 0x5ad7af0,
                                0x5a7ae2b: TARGETS[1], 0x5a7b05e: TARGETS[0], 0x5a7b07d: TARGETS[1]}),
        (0x5b311b0, 0x5b315ae, {0x5b3155c: TARGETS[2]}),
        (0x5ad7af0, 0x5ad7c49, {0x5ad7c36: TARGETS[2]}),
    ]:
        require(im.ends[start] == end, 'caller extent')
        instructions = {i.address: i for i in dis.disasm(im.body(start), start)}
        require(sum(i.size for i in instructions.values()) == end-start, 'caller decode')
        for a, dest in edges.items():
            i = instructions[a]
            require(i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM
                    and i.operands[0].imm == dest, 'caller edge')
            print(hex(start), hex(end), hex(a), i.bytes.hex(), 'call', hex(dest))
        if start == 0x5a79730:
            for a, slot, name, x, y in [(0x5a799eb, 0x64b8d38, 'rpc', 218, 31),
                                        (0x5a7ac45, 0x64b8e98, 'server', 481, 22)]:
                i = instructions[a]
                require(i.mnemonic == 'lea' and i.operands[1].mem.base == cs.x86.X86_REG_RIP
                        and a+i.size+i.disp == slot, 'source operand')
                loc = base['location'](node, slot)
                require(loc == (f'node/src/consensus/{name}.rs', x, y), loc)
                print(hex(a), i.bytes.hex(), hex(slot), loc)


def functions(path):
    obj = uw.Object((path/'main.o').read_bytes())
    return {name: (obj, sec, n) for names, sec, pos, n in obj.functions() if pos == 0
            for name in names}


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    callers(node, im)
    base['check_resume'](node, RESUME)
    for k in (FREE, PANIC):
        require(node.slots[k] == hex(g['SLOTS'][k]), 'slot')
        print('RELATIVE', hex(k), node.slots[k])
    funcs = functions(path/'probe')
    linked = uw.Image((path/'probe/main').read_bytes())
    name, = [n for n in funcs if 'drop_in_place$LT$alloc..vec..Vec' in n]
    bindings, records = {}, []
    for va in TARGETS:
        raw, row = g['measure'](node, im, funcs, linked, bindings, va, name)
        require(len(raw) == 236 and row['source_offset'] == 0, 'one body')
        records.append(row)
    box = bindings[BOX]
    _, helper = g['measure'](node, im, funcs, linked, bindings, BOX, box)
    for row in [*records, helper]:
        addr = linked.symbols[row['symbol']]
        actual = linked.body(addr, row['end']-row['start'])
        fields = row['relocations']
        require(compare(actual, im.body(row['start']), fields)['relocation_qualified'], 'link')
        for field, dest in zip(fields, row['destinations'], strict=True):
            if dest in (ITEM, BOX):
                require(base['destination'](actual, addr, field['offset']) == linked.symbols[bindings[dest]],
                        'local edge')
    obj, sec, size = funcs[bindings[ITEM]]
    print('opaque payload', hex(ITEM), size, digest(obj.section(sec)), len(im.body(ITEM)), digest(im.body(ITEM)))
    wider, escape, single = (functions(path/d) for d in ('wider', 'escape', 'single'))
    for sym, row, offsets, count in [(name, records[0], [62, 150], 219), (box, helper, [13, 39], 65)]:
        obj, sec, size = wider[sym]
        fields = row['relocations']
        require(sorted(obj.relocations(sec)) == [r['offset'] for r in fields], 'control fields')
        bad = compare(obj.section(sec), im.body(row['start']), fields)
        require(not bad['relocation_qualified'] and bad['non_relocation_difference_offsets'] == offsets,
                'payload size')
        print('wider', size, digest(obj.section(sec)), offsets)
        obj, sec, size = escape[sym]
        require(size == count, 'escape control')
        print('escaped Box drop', size, digest(obj.section(sec)))
    obj, sec, size = single[name]
    last, target = obj.frame(sec, 0), node.frame(TARGETS[0])
    require(obj.section(sec) == raw and uw.differences(last, target) == ['cfa']
            and last['cfa'] == target['cfa']+bytes(4), 'FDE control')
    print('without tuple owner', size, digest(obj.section(sec)), last['cfa'].hex())
    return raw, dict(target_sha256=base['SHA'], records=records, existing_box=helper)


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    windows = []
    for i, (row, va) in enumerate(zip(records, TARGETS, strict=True)):
        require(row['start'] == va and row['end'] == va+236 and row['comparison']['relocation_qualified']
                and row['source_body_sha256'] == bodies_sha, 'placement')
        windows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), component='consensus', target='node115',
                            label=f'Consensus RPC boxed future vector drop ({va:#x})', start=va, end=va+236,
                            target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0',
                            source=dict(path=body, encoding='binary', offset=0, body_sha256=bodies_sha),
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
