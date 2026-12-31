"""Compare heartbeat cleanup and its actual nested slice symbol in the same build."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-010-alt-action-serializers')
from rebuild import Image, NODE, SHA, compare, digest, read_object, require
from byte_progress import summarize
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

WINDOW_PREFIX = 'node115-re008-heartbeat-drop-'
PARENT, SLICE = 0x5a53da0, 0x57d7420
FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
EDGES = {
    PARENT: [
        (37, 'BTreeMap', 0x524f190), (124, 'beat7..Map', SLICE), (135, 'beat7..Map', SLICE),
        (166, '_rjem_sdallocx', FREE), (287, '_rjem_sdallocx', FREE),
        (343, 'dying_next', 0x51dcf80), (458, '_rjem_sdallocx', FREE),
        (503, 'dying_next', 0x51e0a80), (532, 'BTreeMap', 0x524c040),
        (549, 'VecDeque', 0x585ab30), (579, '_rjem_sdallocx', FREE),
        (587, 'beat7..Writer', 0x5a4d200), (614, '_rjem_sdallocx', FREE),
        (691, '_rjem_sdallocx', FREE), (717, 'beat7..Map', SLICE),
        (748, '_rjem_sdallocx', FREE), (756, 'panic_in_cleanup', PANIC),
        (771, 'beat7..Map', 0x5a43dc0), (798, 'beat7..Map', 0x5a432b0),
        (810, 'beat7..Writer', 0x5a40290), (818, 'beat7..Writer', 0x5a4d200),
        (833, 'beat7..Context', 0x5a41b00), (841, '_Unwind_Resume', RESUME),
        (847, 'panic_in_cleanup', PANIC)],
    SLICE: [(190, '_rjem_sdallocx', FREE), (231, 'dying_next', 0x51df460),
            (285, 'beat7..Map', 0x57d6af0), (298, '_Unwind_Resume', RESUME),
            (304, 'panic_in_cleanup', PANIC)]
}


def constructor(im):
    start = 0x5a71ee0
    require(im.ends[start] == 0x5a722ec, 'constructor extent')
    ins = {i.address: i for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(im.body(start), start)}
    for site, dest in [(0x5a7229a, PARENT), (0x5a722b1, 0x5a4d200), (0x5a722bb, 0x5a40290),
                       (0x5a722c5, 0x5a432b0), (0x5a722cf, 0x5a43dc0), (0x5a722d9, 0x5a40830)]:
        require(ins[site].mnemonic == 'call' and ins[site].op_str == hex(dest) and dest in im.ends, site)
        print('constructor', hex(site), hex(dest))
    require(im.operand(0x5a720fe, 3) == 0x64b8d08 and
            im.at(0x430c77, 39) == b'node/src/consensus/heartbeat_tracker.rs' and
            struct.unpack('<QII', im.at(0x64b8d10, 16)) == (39, 59, 39), 'Location')
    require(im.operand(0x5a7203c, 3) == 0x93b1d7 and
            im.at(0x93b1d7, 21) == b'validator_latency_ema', 'writer name')
    require(im.operand(0x5a72221, 2) == 0x64e87c0 and
            ins[0x5a7222f].op_str == 'edx, 0x198' and
            im.operand(0x5a72237, 2) == 0x64df508, 'final copy')
    init = 0x5a71aa0
    require(im.ends[init] == 0x5a71d90, 'initialization extent')
    setup = {i.address: i for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(im.body(init), init)}
    for addr, op, args in [
            (0x5a71ae0, 'add', 'rbx, 0x148'),
            (0x5a71b1a, 'lea', 'rax, [rax + rax*4]'),
            (0x5a71b1e, 'mov', 'ecx, dword ptr [rdx + rax*4 + 0x18]'),
            (0x5a71b26, 'movups', 'xmm0, xmmword ptr [rdx + rax*4 + 8]'),
            (0x5a71ba6, 'mov', 'rsi, rbx'),
            (0x5a71ba9, 'lea', 'rdx, [rsp + 0x10]'),
            (0x5a71bb3, 'call', '0x4dda030')]:
        require((setup[addr].mnemonic, setup[addr].op_str) == (op, args), addr)
        print(hex(addr), op, args)
    with NODE.open('rb') as f:
        elf = ELFFile(f)
        plt = elf.get_section_by_name('.rela.plt')
        dyn = elf.get_section_by_name('.rela.dyn')
        require(im.at(RESUME, 2) == bytes.fromhex('ff25') and
                im.operand(RESUME, 2) == 0x64ee178, 'resume stub')
        for section, addr, kind, name in [(plt, 0x64ee178, 7, '_Unwind_Resume'),
                                           (dyn, 0x64df508, 6, 'memcpy')]:
            require(any(r['r_offset'] == addr and r['r_info_type'] == kind and
                        elf.get_section(section['sh_link']).get_symbol(r['r_info_sym']).name == name
                        for r in section.iter_relocations()), name)
        expected = {FREE: 0x635de30, PANIC: 0x1680cab, 0x64b8d08: 0x430c77, 0x64e87c0: 0x5a71aa0}
        slots = {r['r_offset']: r['r_addend'] for r in dyn.iter_relocations()
                 if r['r_info_type'] == 8 and r['r_offset'] in expected}
        require(slots == expected, slots)
        print('RELATIVE', [(hex(a), hex(v)) for a, v in slots.items()])


def measure(im, va, obj):
    code, fields = obj
    target = im.body(va)
    result = compare(code, target, [r for r, _ in fields]) if len(code) == len(target) else None
    return dict(start=va, end=im.ends[va], target_body_sha256=digest(target),
                source_body_sha256=digest(code), size=len(code), comparison=result)


def accepted(row):
    return bool(row['comparison'] and row['comparison']['relocation_qualified'])


def validate(im, va, funcs, name):
    code, fields = funcs[name]
    row = measure(im, va, funcs[name])
    require(accepted(row), name)
    target = im.body(va)
    linked = bytearray(code)
    targets, masked, helpers = {}, set(), []
    for (r, (kind, sym)), (off, label, dest) in zip(fields, EDGES[va], strict=True):
        typ = 9 if dest in (FREE, PANIC) else 4
        require(kind == 'symbol' and label in sym and
                r == dict(offset=off, width=4, kind=typ, addend=-4), (r, sym))
        require(im.operand(va, off) == dest and targets.setdefault(dest, sym) == sym, hex(dest))
        require(code[off-1] == 0xe8 if typ == 4 else code[off-2:off] == b'\xff\x15', off)
        masked.update(range(off, off+4))
        linked[off:off+4] = struct.pack('<i', dest-va-off-4)
        if typ == 4 and dest != RESUME and dest not in [h['start'] for h in helpers]:
            helper = measure(im, dest, funcs[sym])
            helpers.append(helper)
            print('callee', hex(dest), helper['size'], len(im.body(dest)), accepted(helper))
    require(len(set(targets.values())) == len(targets) and linked == target, 'placements')
    rels = [r for r, _ in fields]
    for i in range(len(code)):
        changed = bytearray(linked)
        changed[i] ^= 1
        require(changed != target, i)
        if i not in masked:
            require(not compare(bytes(changed), target, rels)['relocation_qualified'], i)
    try:
        compare(code[:-1], target, rels)
    except ValueError:
        pass
    else:
        raise ValueError('truncation')
    print(hex(va), len(code), 'bytes', len(masked), 'in fields, mutations and truncation rejected')
    row.update(symbol=name, relocations=rels, destinations=EDGES[va],
               symbols={hex(a): s for a, s in targets.items()}, helpers=helpers)
    return row, targets


def objects(path):
    funcs = {}
    for p in sorted(path.glob('beat7.beat7*.rcgu.o')):
        for name, code, fields in read_object(p)[0]:
            funcs[name] = None if name in funcs else (code, fields)
    parent, = [n for n in funcs if 'beat7..Heartbeat' in n]
    return funcs, parent


def check(base):
    im = Image(NODE.read_bytes())
    print('RE-008 #3926 node115', SHA)
    constructor(im)
    require(len(im.body(PARENT)) == 851 and len(im.body(SLICE)) == 308, 'extents')
    funcs, parent = objects(base / 'limited')
    root, names = validate(im, PARENT, funcs, parent)
    child, _ = validate(im, SLICE, funcs, names[SLICE])
    root["source_offset"] = 0
    child["source_offset"] = len(funcs[parent][0])
    records = [root, child]
    bodies = funcs[parent][0] + funcs[names[SLICE]][0]
    # The constructor can destroy the first map before building the whole tracker.
    solo, = [n for n in funcs if 'drop_in_place$LT$beat7..Map$LT$u64' in n]
    first = measure(im, 0x5a40830, funcs[solo])
    require(accepted(first) and first['size'] == 224, solo)
    children = []
    for field, (kind, sym) in funcs[solo][1]:
        addr = im.operand(first['start'], field['offset'])
        require(kind == 'symbol' and sym == names[addr], hex(addr))
        children.append(hex(addr))
    require(children.count(hex(SLICE)) == 3, 'shared slice')
    first.update(symbol=solo, destinations=children)
    print('first map', first['size'], children)
    controls = {'first_map': first}
    for mode in ('default', 'swapped'):
        alt, name = objects(base / mode)
        row = measure(im, PARENT, alt[name])
        require(row['size'] == 851 and accepted(row) == (mode == 'default'), mode)
        controls[mode] = row
        print(mode, row['size'], len(row['comparison']['non_relocation_difference_offsets']), 'differences')
        if mode == 'default':
            row['helpers'] = []
            for r, (_, sym) in alt[name][1]:
                if r['offset'] in (124, 810):
                    dest = im.operand(PARENT, r['offset'])
                    helper = measure(im, dest, alt[sym])
                    require(accepted(helper) == (dest == 0x5a40290), dest)
                    row['helpers'].append(helper)
                    print(mode, hex(dest), helper['size'], accepted(helper))
    for mode in ('two', 'wide'):
        alt, name = objects(base / mode)
        row = measure(im, PARENT, alt[name])
        require(row['size'] == 715, mode)
        slices, = [n for n in alt if 'drop_in_place$LT$$u5b$$LP$u64' in n]
        row['helpers'] = []
        for caller, targets in [(name, [0x51dcf80, 0x51e0a80]), (slices, [0x51df460])]:
            symbols = [v for _, (_, v) in alt[caller][1] if 'dying_next' in v]
            for sym, va in zip(symbols, targets, strict=True):
                helper = measure(im, va, alt[sym])
                require(helper['size'] == 938 and
                        accepted(helper) == (mode == 'two' or va == 0x51df460), hex(va))
                helper['symbol'] = sym.split('.llvm.')[0]
                row['helpers'].append(helper)
                print(mode, hex(va), helper['size'],
                      len(helper['comparison']['non_relocation_difference_offsets']), 'differences')
        controls[mode] = row
    print(summarize([r['comparison'] for r in records]))
    return bodies, dict(target_sha256=SHA, records=records, controls=controls)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(HERE.parents[2]).as_posix()
    path, report = packet + '/bodies.bin', packet + '/census.json'
    windows = []
    offset = 0
    for i, r in enumerate(records):
        va = r['start']
        label = 'Heartbeat tracker drop' if va == PARENT else 'Heartbeat nested row slice drop'
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, 'x'), component='consensus' if va == PARENT else 'foundation',
            dependency=None if va == PARENT else 'rust-core', target='node115',
            label=f'{label} ({va:#x})', start=va, end=r['end'],
            target_body_sha256=r['target_body_sha256'],
            source_kind='Rust 1.95.0 drop glue for independent heartbeat ownership model',
            source=dict(path=path, encoding='binary', offset=offset, body_sha256=r['source_body_sha256']),
            boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
            relocations=dict(path=report, pointer=['records', i, 'relocations'])))
        offset += r['size']
    return dict(windows=windows, evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('base', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    body, report = check(args.base)
    for file, content in [('bodies.bin', body), ('census.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode())]:
        print(file, digest(content))
        if args.record:
            (HERE / file).write_bytes(content)
        else:
            require((HERE / file).read_bytes() == content, file)
