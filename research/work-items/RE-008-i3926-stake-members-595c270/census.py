"""RE-008 #3926. Follow the three state calls through stake lookup and key collection."""
import argparse
import json
from pathlib import Path
import runpy

import capstone as cs

HERE = Path(__file__).resolve().parent
prev = runpy.run_path(str(HERE.parent / 'RE-008-i3926-tc-admit-5b2b460/census.py'))
g, base, uw, require, digest, compare = (prev[k] for k in ('g', 'base', 'uw', 'require', 'digest', 'compare'))
WINDOW_PREFIX = 'node115-re008-stake-members-'
MEMBERS, SET, KEYS, STEP = 0x595c270, 0x53458a0, 0x5b874a0, 0x5133940
ENTRY, STAKES, SORT = 0x64e8708, 0x64e64b0, 0x64e4df8
MALLOC, FREE, FAIL, ERROR = 0x64df480, 0x64df4a0, 0x64df490, 0x64df498
RESUME, RESERVE = 0x63f0a50, 0x5963a10
SLOTS = {ENTRY: MEMBERS, STAKES: 0x595e5c0, SORT: 0x4f3cef0, MALLOC: 0x6355830, FREE: 0x635de30,
         FAIL: 0x141e251, ERROR: 0x141e264, 0x64df830: 0x1680c10}
g['SLOTS'].update(SLOTS)
g['EDGES'].update({
    MEMBERS: [STAKES, SET],
    SET: [KEYS, MALLOC, 0x4ca9730, FREE, 0x53e5830, FAIL, SORT, FREE, RESUME],
    KEYS: [STEP, ERROR, MALLOC, STEP, RESERVE, ERROR, FREE, RESUME],
})
g['ROLES'].update({SET: 'btree..set..BTreeSet', KEYS: 'spec_from_iter..SpecFromIter',
                   STEP: '3map4step', MALLOC: '_rjem_malloc', 0x4ca9730: 'bulk_push',
                   0x53e5830: 'insertion_sort_shift_left', FAIL: 'handle_alloc_error',
                   SORT: 'driftsort_main', ERROR: 'handle_error', RESERVE: 'do_reserve_and_handle'})
base['EDGES'][STEP] = [(505, 0x64a3718), (511, 0x64df830), (520, 0x64a2068), (526, 0x64df830)]


def callers(node, im):
    base['check_resume'](node, RESUME)
    for slot, va in SLOTS.items():
        require(node.slots[slot] == hex(va), hex(slot))
        print('RELATIVE', hex(slot), hex(va))
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    for start, end, site, branch in [(0x2e098e0, 0x2e11140, 0x2e0a798, 0x2e0a9d8),
                                      (0x2e11b00, 0x2e13c3a, 0x2e11bf5, 0x2e12be4),
                                      (0x2e1b6b0, 0x2e1da0e, 0x2e1ba79, 0x2e1d171)]:
        require(im.ends[start] == end, 'caller extent')
        code = {i.address:i for i in dis.disasm(im.body(start), start)}
        require(code[site].bytes[:2] == b'\xff\x15' and im.operand(site, 2) == ENTRY, 'GOT call')
        i = code[site+6]
        if i.mnemonic == 'movzx':
            i = code[i.address+i.size]
        j = code[i.address+i.size]
        require(i.mnemonic == 'cmp' and i.op_str.endswith(', 0x2e') and
                j.mnemonic == 'jne' and j.op_str == hex(branch), 'success tag')
        print(hex(start), hex(end), hex(site), im.at(site, j.address+j.size-site).hex(), i.op_str, j.op_str)
    loc = base['location'](node, 0x6451b88)
    require(loc == ('node/src/consensus/state.rs', 550, 17) and
            im.operand(0x2e0ab42, 3) == 0x6451b88, 'state')
    print('0x2e0ab42', loc)


def controls(path, funcs, bindings, im, keys, fields):
    for case, lengths in [('default_hint', [304, 415, 607, 500]), ('sixteen', [304, 425, 816, 5])]:
        other = prev['functions'](path/case/'out')
        for va, length in zip([MEMBERS, SET, KEYS, STEP], lengths, strict=True):
            name = bindings[va]
            obj, sec, size = other[name]
            print(case, hex(va), size, digest(obj.section(sec)))
            require(size == length, case)
            if va == MEMBERS:
                good, index, _ = funcs[name]
                require(obj.section(sec) == good.section(index), 'same caller')
    for twin in (0x2ee54f0, 0x3db9910, 0x3dd4ec0):
        require(compare(keys, im.body(twin), fields)['relocation_qualified'], 'collector shape')
        dest = [im.operand(twin, off) for off in (0x60, 0x214, 0x28e)]
        print('different collector', hex(twin), *map(hex, dest))
        require(dest[0] == dest[1] != STEP and dest[2] != RESERVE, 'collector identity')
    for off in (0x4b, 0x169):
        require(im.operand(SET, off) != im.operand(0x5345700, off), 'set identity')
        print('set vs 0x5345700', hex(off), hex(im.operand(SET, off)), hex(im.operand(0x5345700, off)))


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    callers(node, im)
    out = path/'probe/out'
    funcs = prev['functions'](out)
    linked = uw.Image((out/'node').read_bytes())
    name, = [k for k in funcs if 'validators7members17' in k]
    bindings = {MEMBERS: name}
    records = []
    bodies = b''
    for va in (MEMBERS, SET, KEYS):
        sym = bindings[va]
        data, row = g['measure'](node, im, funcs, linked, bindings, va, sym)
        row['source_offset'] = None
        if va != SET:
            row['source_offset'] = len(bodies)
            bodies += data
        records.append(row)
        addr = linked.symbols[sym]
        actual = linked.body(addr, len(data))
        require(compare(actual, im.body(va), row['relocations'])['relocation_qualified'], 'linked')
        for field, dest in zip(row['relocations'], row['destinations'], strict=True):
            at = base['destination'](actual, addr, field['offset'])
            if field['kind'] == 4:
                if dest == RESUME:
                    base['check_resume'](linked, at)
                else:
                    require(at == linked.symbols[bindings[dest]], bindings[dest])
            elif dest in (STAKES, SORT):
                require(linked.slots[at] == bindings[dest], 'linked slot')
    controls(path, funcs, bindings, im, data, row['relocations'])
    step = bindings[STEP]
    obj, sec, length = funcs[step]
    require(not uw.differences(obj.frame(sec, 0), node.frame(STEP)), 'tree unwind')
    probe, = [(code, rels) for f in sorted(out.glob('node.node.*.rcgu.o'))
              for sym, code, rels in base['read_object'](f)[0] if sym == step]
    require(len(probe[0]) == length and probe[0] == obj.section(sec), 'tree object')
    # A local .rodata symbol can name the path instead of a numeric VA.
    address = linked.symbols[step]
    for offset in (505, 520):
        slot = base["destination"](linked.body(address, length), address, offset)
        ref = linked.slots[slot]
        if ref in linked.symbols:
            linked.slots[slot] = hex(linked.symbols[ref])
    tree = base['evidence'](STEP, step, {step:probe}, linked, node, im, bindings)
    print('tree', tree['comparison'], node.frame(STEP)['cfa'].hex(), tree['sites'])
    require(len(bindings) == len(set(bindings.values())), 'alias')
    return bodies, dict(target_sha256=base['SHA'], records=records, tree=tree,
                        bindings={hex(k):v for k,v in bindings.items()})


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    windows = []
    for idx, start, size, label in [(0, MEMBERS, 304, 'Validator addresses from round stakes'),
                                    (2, KEYS, 816, 'Vec of validator keys from stake iterator')]:
        row = records[idx]
        require(row['start'] == start and row['end'] == start+size and row['comparison']['relocation_qualified']
                and row['source_offset'] == (304 if idx else 0), 'membership')
        window = dict(id=WINDOW_PREFIX+format(start, 'x'), component='consensus', target='node115',
                      label=f'{label} ({start:#x})', start=start, end=start+size,
                      target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0 ThinLTO',
                      source=dict(path=body, encoding='binary', offset=row['source_offset'],
                                  body_sha256=row['source_body_sha256']),
                      boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
                      relocations=dict(path=report, pointer=['records', idx, 'relocations']))
        if start == KEYS:
            window['dependency'] = 'rust-alloc'
        windows.append(window)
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
