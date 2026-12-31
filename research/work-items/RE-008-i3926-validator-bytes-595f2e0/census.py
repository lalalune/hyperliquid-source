"""RE-008 #3926. Validator byte counters and pending-record cleanup."""
import argparse
import json
from pathlib import Path
import runpy

import capstone as cs

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent / 'RE-008-i3926-tc-admit-5b2b460/census.py'))
b = runpy.run_path(str(HERE.parent / 'RE-008-node115-consensus-identity-batch-23/verify.py'))
uw, base, require, compare, digest = (prior[k] for k in ('uw', 'base', 'require', 'compare', 'digest'))
WINDOW_PREFIX = 'node115-re008-validator-bytes-'
BUILD, CREATE, DROP = 0x595f2e0, 0x595e810, 0x594aee0
TX, OTHER = 0x9383f5, 0x4578c0
A, B = b'consensus_validator_tx_bytes', b'consensus_validator_non_tx_bytes'
SLOTS = {0x64e7498: BUILD, 0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df498: 0x141e264,
         0x64df4a0: 0x635de30, 0x64e6f10: 0x5a8e8a0, 0x64e6f08: 0x5a8e150, 0x64df4c0: 0x1680cab}
new = ('4node6create17', 4, CREATE)
error = ('raw_vec12handle_error', 9, 0x64df498)
edges = [
    b['ALLOC'], b['ALLOC'], b['data']('anon.', TX, b['text'](A), 8),
    b['data']('anon.', TX, b['text'](A)), new, b['ALLOC'],
    b['data']('anon.', OTHER, b['text'](B), 12), b['data']('anon.', OTHER, b['text'](B)), new,
    ('18handle_alloc_error', 9, 0x64df490), error, error, ('9drop_slow', 9, 0x64e6f10),
    ('9drop_slow', 9, 0x64e6f08), b['CLEANUP'], ('btree..map..BTreeMap', 4, 0x5242510),
    b['RESUME'], b['CLEANUP']]
INNER = 0x594e400
writer = ('node..base..Owned', 4, 0x59538f0)
tables = {0x4ecfb90: 59, 0x4ecfb50: 54}
inner_edges = [b['FREE']]*5 + [writer, b['FREE'], ('RawTable', 4, 0x4ecfb90), writer,
                              b['CLEANUP'], ('RawTable', 4, 0x4ecfb50), b['RESUME']]
RULES = [
    ('Consensus validator byte counters', '4node7metrics17', BUILD, 418, edges),
    ('Consensus pending metric cleanup', 'Option.*base..Pending', DROP, 55, [b['FREE']]),
    ('Consensus shared metric allocation cleanup', 'ArcInner.*node..base..Root', INNER, 439, inner_edges),
]


def context(node, im):
    for slot, addr in SLOTS.items():
        require(node.slots[slot] == hex(addr), slot)
        print('RELATIVE', hex(slot), hex(addr))
    base['check_resume'](node, 0x63f0a50)
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    for start, call, site, loc in [(0x2af0660, 0x2af1e4b, 0x2af1d6e, 0x6448268),
                                   (0x2cbbbe0, 0x2cbd51e, 0x2cbd441, 0x644e470)]:
        code = {i.address: i for i in dis.disasm(im.body(start), start)}
        require(code[call].bytes[:2] == b'\xff\x15' and im.operand(call, 2) == 0x64e7498, call)
        require(code[site].mnemonic == 'lea' and im.operand(site, code[site].size-4) == loc and
                base['location'](node, loc) == ('node/src/consensus/server.rs', 83, 40), loc)
        print('server', hex(start), hex(im.ends[start]), hex(site), hex(loc), base['location'](node, loc))
        for i in code.values():
            if call-16 <= i.address <= call:
                print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    require(im.operand(0x595eb78, 1) == DROP and im.at(0x595eb78, 1) == b'\xe8', 'pending drop')
    require(im.operand(0x595ebeb, 1) == INNER and im.at(0x595ebeb, 1) == b'\xe8', 'allocation drop')
    for va in (BUILD, CREATE, DROP, INNER):
        print('FDE', hex(va), hex(im.ends[va]), digest(im.body(va)))
        for i in dis.disasm(im.body(va), va):
            if va != CREATE or 0x595eb60 <= i.address <= 0x595eb8a or i.address >= 0x595ebe0 or 0x595e9cd <= i.address <= 0x595ea5a:
                print(hex(i.address), i.bytes.hex(), (i.mnemonic+' '+i.op_str).rstrip())


def objects(path):
    return [b['prior'].Object(f.read_bytes()) for f in sorted(path.glob('node.node.*.rcgu.o'))]


def check(path):
    node, target = uw.load_target(), b['Target']()
    require(base['SHA'] == b['SHA'], 'target')
    print('node #115', base['SHA'])
    im = base['Image'](node.data)
    context(node, im)
    probe = path/'probe'
    objs = objects(probe)
    linked = uw.Image((probe/'node').read_bytes())
    funcs = prior['functions'](probe)
    helpers = {}
    for file in probe.glob('node.base.*.rcgu.o'):
        obj = uw.Object(file.read_bytes())
        for aliases, sec, pos, size in obj.functions():
            for sym in aliases:
                if pos == 0 and '9drop_slow17' in sym:
                    helpers[sym] = obj, sec, size
    records, code, names = [], b'', {}
    for spec in RULES[:2]:
        _, pat, va, size, _ = spec
        row, raw = b['analyze'](target, objs, *spec)
        sym, obj, idx = b['pick'](objs, pat, va, size)
        names[va] = sym
        addr = linked.symbols[sym]
        actual = linked.body(addr, size)
        require(compare(actual, im.body(va), row['relocations'])['relocation_qualified'], 'linked')
        print(hex(va), sym, row['comparison'])
        for off, kind, add, ref, _, _ in obj.relocs(idx):
            print(hex(off), kind, add, ref, hex(im.operand(va, off)))
            if '9drop_slow' in ref or 'btree..map..BTreeMap' in ref:
                dest = im.operand(va, off)
                if kind == 9:
                    dest = SLOTS[dest]
                else:
                    require(base['destination'](actual, addr, off) == linked.symbols[ref], ref)
                helper, section, length = (funcs | helpers)[ref]
                require(length != len(im.body(dest)), 'revisit cleanup')
                print('unmatched cleanup', hex(dest), length, len(im.body(dest)), digest(helper.section(section)))
            if '4node6create17' in ref:
                key = ref.removeprefix('.text.')
                require(names.setdefault(CREATE, key) == key and
                        base['destination'](actual, addr, off) == linked.symbols[key], 'shared constructor')
        frame = node.frame(va)
        obj2, sec, n = funcs[sym]
        require(size == n and obj2.section(sec) == raw, sym)
        for f in (obj2.frame(sec, 0), linked.frame(addr)):
            why = uw.cause(f, frame)
            require(why in ('equal', 'padding'), why)
            print('unwind', why, digest(f['cie']), f['cfa'].hex(), frame['cfa'].hex(), f['sites'])
        for bad in (raw[:-1], raw+b'\0'):
            try:
                compare(bad, im.body(va), row['relocations'])
            except ValueError:
                continue
            raise ValueError('extent')
        print('rejected', size, 'bit flips and both extent mutations')
        records.append(row | dict(source_offset=len(code)))
        code += raw
    obj, sec, size = funcs[names[CREATE]]
    refs = [(o, prior['g']['symbol'](obj, i)) for o, (kind, i, add) in obj.relocations(sec).items()
            if kind == 4 and add == -4]
    off, = [o for o, name in refs if name == names[DROP]]
    addr = linked.symbols[names[CREATE]]
    require(base['destination'](linked.body(addr, size), addr, off) == linked.symbols[names[DROP]], 'drop')
    print('create calls pending cleanup', hex(off), 'unmatched create', size, len(im.body(CREATE)))
    require(size != len(im.body(CREATE)), 'revisit helper')
    other = objects(path/'rename')
    _, obj, idx = b['pick'](other, *RULES[0][1:4])
    require(obj.body(idx) == code[:418], 'same-size rename control')
    try:
        b['analyze'](target, other, *RULES[0])
    except ValueError as exc:
        require(exc.args == (A,), exc)
        print('rename rejected by literal binding', exc)
    else:
        raise ValueError('rename passed')
    local = path/'local'
    linked = uw.Image((local/'node').read_bytes())
    funcs = prior['functions'](local)
    objs = objects(local)
    row, raw = b['analyze'](target, objs, *RULES[2])
    name, = [k for k in funcs if 'ArcInner$LT$node..base..Root' in k]
    build, = [k for k in funcs if '4node7metrics17' in k]
    create, = [k for k in funcs if '4node6create17' in k]
    print('local metrics and create extents', funcs[build][2], funcs[create][2])
    obj, sec, size = funcs[create]
    off, = [o for o, (kind, i, add) in obj.relocations(sec).items()
            if kind == 4 and add == -4 and prior['g']['symbol'](obj, i) == name]
    addr = linked.symbols[create]
    require(base['destination'](linked.body(addr, size), addr, off) == linked.symbols[name], name)
    print('local create to allocation drop', hex(off))
    obj, sec, size = funcs[name]
    addr = linked.symbols[name]
    actual = linked.body(addr, size)
    require(raw == obj.section(sec) and compare(actual, im.body(INNER), row['relocations'])['relocation_qualified'], name)
    frame = node.frame(INNER)
    for f in [obj.frame(sec, 0), linked.frame(addr)]:
        require(not uw.differences(f, frame), 'inner unwind')
    print(hex(INNER), name, row['comparison'], 'exact unwind', frame['cfa'].hex(), frame['sites'])
    for off, (kind, i, add) in sorted(obj.relocations(sec).items()):
        ref = prior['g']['symbol'](obj, i)
        dest = im.operand(INNER, off)
        print(hex(off), kind, add, ref, hex(dest))
        if kind == 4 and dest != 0x63f0a50:
            require(base['destination'](actual, addr, off) == linked.symbols[ref], ref)
            helper, section, length = funcs[ref]
            if dest in tables:
                require(length == tables[dest], ref)
                field, = helper.relocations(section)
                tag, j, delta = helper.relocations(section)[field]
                require((tag, delta, prior['g']['symbol'](helper, j)) == (9, -4, '_rjem_sdallocx'), ref)
                require(im.operand(dest, field) == 0x64df4a0, ref)
                result = compare(helper.section(section), im.body(dest), [dict(offset=field, kind=tag, width=4, addend=delta)])
                require(result['relocation_qualified'], ref)
                print('supporting table', result)
            else:
                require(dest == 0x59538f0 and length != len(im.body(dest)), ref)
                print('unmatched writer', length, len(im.body(dest)))
    for bad in (raw[:-1], raw+b'\0'):
        try:
            compare(bad, im.body(INNER), row['relocations'])
        except ValueError:
            continue
        raise ValueError('extent')
    print('rejected', size, 'bit flips and both extent mutations')
    records.append(row | dict(source_offset=len(code)))
    code += raw
    return code, dict(target_sha256=base['SHA'], records=records)


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    windows = []
    for i, (row, rule) in enumerate(zip(records, RULES, strict=True)):
        label, _, va, size, _ = rule
        require(row['start'] == va and row['end'] == va+size and row['comparison']['relocation_qualified'], va)
        windows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), component='consensus', target='node115',
            label=f'{label} ({va:#x})', start=va, end=va+size,
            target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0 ThinLTO',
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
