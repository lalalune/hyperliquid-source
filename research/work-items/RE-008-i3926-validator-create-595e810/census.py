"""RE-008 #3926. Static comparison of validator metric allocation on node #115."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
previous = runpy.run_path('research/work-items/RE-008-i3926-validator-bytes-595f2e0/census.py')
uw, base, require, compare, digest = (previous[k] for k in ('uw', 'base', 'require', 'compare', 'digest'))
prior, batch = previous['prior'], previous['b']
symbol = prior['g']['symbol']
WINDOW_PREFIX = 'node115-re008-validator-create-'
CREATE, END = 0x595e810, 0x595ebfe
TLS, DATA, CALLBACK = -0x450, 0x64b6f18, 0x59450a0
SLOW, RESUME, INNER = 0x4e39080, 0x63f0a50, 0x594e400
ALLOC, COPY, ERROR, FREE, PANIC = 0x64df480, 0x64df508, 0x64df490, 0x64df4a0, 0x64df4c0
C, B, A, PENDING = 0x4ecfb90, 0x4ecfb50, 0x4ecfdc0, 0x594aee0
EDGES = [TLS, DATA, DATA+16, CALLBACK, ALLOC, COPY, ERROR, SLOW, SLOW, DATA, DATA+16,
         SLOW, DATA, DATA+16, SLOW, DATA, DATA+16, C, PENDING, FREE, B, A, RESUME,
         PANIC, A, FREE, RESUME, INNER, RESUME, PANIC]
SLOTS = {ALLOC: '_rjem_malloc', COPY: 'memcpy', ERROR: 'handle_alloc_error',
         FREE: '_rjem_sdallocx', PANIC: 'panic_in_cleanup'}
DIRECT = {SLOW: 'get_or_init_slow', RESUME: '_Unwind_Resume', INNER: 'ArcInner',
          C: 'RawTable', B: 'RawTable', A: 'RawTable', PENDING: 'base..Pending'}


def get_create(path):
    funcs = prior['functions'](path)
    for f in path.glob('node.base.*.rcgu.o'):
        obj = uw.Object(f.read_bytes())
        for names, sec, pos, size in obj.functions():
            for name in names:
                if 'get_or_init_slow' in name:
                    require(pos == 0 and name not in funcs, name)
                    funcs[name] = obj, sec, size
    name, = [n for n in funcs if '4node6create17' in n]
    return funcs, name


def dependencies(node, im, path, linked, funcs, name):
    base['check_resume'](node, RESUME)
    for slot in SLOTS.keys() - {COPY}:
        require(node.slots[slot] == hex(previous['SLOTS'][slot]), slot)
    elf = ELFFile(BytesIO(node.data))
    rel, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == COPY]
    require(rel['r_info_type'] == 6 and rel['r_addend'] == 0 and
            elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name == 'memcpy', 'copy')
    print('GLOB_DAT', hex(COPY), 'memcpy')
    for slot in sorted(SLOTS.keys() - {COPY}):
        print('RELATIVE', hex(slot), node.slots[slot], SLOTS[slot])
    rule = previous['RULES'][0]
    caller, raw = batch['analyze'](batch['Target'](), previous['objects'](path), *rule)
    parent, = [n for n in funcs if '4node7metrics17' in n]
    obj, sec, length = funcs[parent]
    start = linked.symbols[parent]
    require(obj.section(sec) == raw and length == 418, 'caller')
    sites = [o for o, (k, j, a) in sorted(obj.relocations(sec).items())
             if k == 4 and a == -4 and symbol(obj, j) == name]
    require([o + rule[2] - 1 for o in sites] == [0x595f38c, 0x595f3da], sites)
    for o in sites:
        require(base['destination'](linked.body(start, length), start, o) == linked.symbols[name], o)
    print('supporting caller', hex(rule[2]), previous['A'], previous['B'], sites, caller['comparison'])


def table(node, im, linked, obj, rel, local):
    sec, add = obj.place(rel)
    require(add == -4 and obj.section(sec) == im.at(DATA, 32) == bytes(32), 'table')
    (off, (kind, idx, delta)), = obj.relocations(sec).items()
    _, _, section, pos, _ = obj.syms[idx]
    require((off, kind, delta, pos) == (0, 1, 0, 0), 'empty group pointer')
    require(node.slots[DATA] == '0x450150' and all(DATA+i not in node.slots for i in (8, 16, 24)), 'group')
    require(obj.section(section) == im.at(0x450150, 16) == bytes([255])*16, 'empty group')
    a = linked._offset('.data.rel.ro', local)
    b = linked._offset('.rodata', int(linked.slots[local], 16))
    require(linked.data[a:a+32] == bytes(32) and linked.data[b:b+16] == bytes([255])*16, 'linked table')
    print('empty table', hex(DATA), im.at(DATA, 32).hex(), node.slots[DATA], im.at(0x450150, 16).hex())


def support(node, im, linked, funcs, dest, ref):
    obj, sec, length = funcs[ref]
    raw, target = obj.section(sec), im.body(dest)
    if dest == INNER:
        require((length, len(target)) == (221, 439), 'recheck cleanup')
        print('unmatched allocation cleanup', hex(dest), length, digest(raw), len(target), digest(target))
        return
    fields = []
    for o, (k, j, add) in obj.relocations(sec).items():
        role, kind, addr = ('linux9getrandom', 4, 0x5c9fdb0) if dest == SLOW else ('_rjem_sdallocx', 9, FREE)
        require(role in symbol(obj, j) and k == kind and add == -4 and im.operand(dest, o) == addr, ref)
        fields.append(dict(offset=o, width=4, kind=k, addend=add))
        print('helper edge', hex(dest), hex(o), symbol(obj, j), hex(addr))
    require(len(fields) == int(dest != CALLBACK) and length == len(target), 'support extent')
    result = compare(raw, target, fields)
    require(result['relocation_qualified'], ref)
    frame = node.frame(dest)
    status = [uw.cause(f, frame) for f in (obj.frame(sec, 0), linked.frame(linked.symbols[ref]))]
    require(all(x in ('equal', 'padding') for x in status), status)
    print('supporting', hex(dest), digest(raw), digest(target), status, result)


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('Linux x86-64 node #115', base['SHA'])
    probe = path/'probe'
    funcs, name = get_create(probe)
    linked = uw.Image((probe/'node').read_bytes())
    dependencies(node, im, probe, linked, funcs, name)
    obj, sec, size = funcs[name]
    raw, target = obj.section(sec), im.body(CREATE)
    start = linked.symbols[name]
    actual = linked.body(start, size)
    frame = node.frame(CREATE)
    require(len(raw) == size == len(target) == END-CREATE == frame['range'], 'extent')
    for f in (obj.frame(sec, 0), linked.frame(start)):
        require(not uw.differences(f, frame), 'unwind')
    print('FDE', hex(CREATE), hex(END), name, digest(raw), digest(target))
    print('unwind', digest(frame['cie']), frame['cfa'].hex(), frame['lsda'].hex(), frame['sites'])
    for i in cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(target, CREATE):
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+' '+i.op_str).rstrip())
    placed = bytearray(raw)
    fields, binding, masks = [], {}, {}
    for (off, rel), dest in zip(sorted(obj.relocations(sec).items()), EDGES, strict=True):
        kind, idx, add = rel
        ref = symbol(obj, idx)
        want = 22 if dest == TLS else 9 if dest in SLOTS else 4 if dest in DIRECT else 2
        require(kind == want and add == (12 if dest == DATA+16 else -4), ref)
        require(raw[off:off+4] == bytes(4), off)
        field = dict(offset=off, width=4, kind=kind, addend=add)
        fields.append(field)
        masks.update({i: (off, dest) for i in range(off, off+4)})
        print(hex(off), kind, add, ref, hex(dest))
        if kind == 22:
            require(off == 0x17 and 'RandomState3new4KEYS' in ref, ref)
            require(raw[off-3:off] == bytes.fromhex('4c8b2d') and actual[off-3:off] == bytes.fromhex('49c7c5'), 'TLS')
            field['relaxation'] = 'gottpoff-ie-le'
            placed[off-3:off] = actual[off-3:off]
            struct.pack_into('<i', placed, off, TLS)
            print('TLS', raw[off-3:off+4].hex(), actual[off-3:off+4].hex(), placed[off-3:off+4].hex())
            continue
        require(im.operand(CREATE, off) == dest, 'target edge')
        struct.pack_into('<i', placed, off, dest-CREATE-off-4)
        local = base['destination'](actual, start, off)
        first = dest not in binding
        require(binding.setdefault(dest, ref) == ref, 'shared referent')
        if kind == 9:
            require(SLOTS[dest] in ref, ref)
        elif dest in (DATA, DATA+16):
            if dest == DATA and first:
                table(node, im, linked, obj, rel, local)
                table_addr = local
            require(ref == binding[DATA] and local == table_addr+dest-DATA, 'table offset')
        else:
            require(DIRECT.get(dest, 'FnOnce9call_once') in ref, ref)
            if dest != RESUME:
                require(local == linked.symbols[ref], ref)
                if first:
                    support(node, im, linked, funcs, dest, ref)
    result = compare(raw, target, fields)
    require(placed == target and result['relocation_qualified'], 'placement')
    print('comparison', result)
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        try:
            passed = compare(raw, bad, fields)['relocation_qualified']
        except ValueError:
            passed = False
        require(passed == (i in masks), 'field vs opcode')
        if passed:
            off, dest = masks[i]
            observed = (struct.unpack_from('<i', bad, off)[0] if dest == TLS
                        else base['destination'](bad, CREATE, off))
            require(observed != dest, 'edge control')
    for bad in (raw[:-1], raw+b'\0'):
        try:
            compare(bad, target, fields)
        except ValueError:
            continue
        raise ValueError('extent control')
    print('rejected', size, 'bit flips and both extent mutations')
    other, key = get_create(path/'control')
    o, s, n = other[key]
    order = [(off, symbol(o, idx)) for off, (_, idx, _) in sorted(o.relocations(s).items())]
    error, = [off for off, ref in order if 'handle_alloc_error' in ref]
    slow = [off for off, ref in order if 'get_or_init_slow' in ref]
    require(n == 1010 and len(slow) == 4 and max(slow) < error, 'branch weight control')
    print('equal branch weights', n, digest(o.section(s)), 'slow fields', slow, 'error field', error)
    return raw, dict(target_sha256=base['SHA'], records=[dict(
        start=CREATE, end=END, source_offset=0, symbol=name, source_body_sha256=digest(raw),
        target_body_sha256=digest(target), comparison=result, relocations=fields,
        destinations=EDGES, sites=frame['sites'])])


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row, = records
    require(row['start'] == CREATE and row['end'] == END and row['source_body_sha256'] == bodies_sha
            and row['comparison']['relocation_qualified'], 'create record')
    window = dict(id=WINDOW_PREFIX+format(CREATE, 'x'), component='consensus', target='node115',
                  label='Validator byte counter shared allocation (0x595e810)', start=CREATE, end=END,
                  target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0 ThinLTO',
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
