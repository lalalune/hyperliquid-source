"""Static node 115 comparison for the heartbeat fault collector."""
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
WINDOW_PREFIX = 'node115-re008-heartbeat-collect-'
VA, NEXT, CLASSIFY, RESERVE = 0x5b72830, 0x5138730, 0x5a30130, 0x5963a10
MALLOC, ERROR, FREE, RESUME = 0x64df480, 0x64df498, 0x64df4a0, 0x63f0a50
STEP = 'btree..map..Iter'
HIT = '6status8classify'
EDGES = {VA: [
    (36, STEP, NEXT), (74, HIT, CLASSIFY), (96, STEP, NEXT),
    (238, '_rjem_malloc', MALLOC), (484, STEP, NEXT), (503, HIT, CLASSIFY),
    (641, 'do_reserve_and_handle', RESERVE), (718, 'handle_error', ERROR),
    (754, '_rjem_sdallocx', FREE), (762, '_Unwind_Resume', RESUME)]}


def trace(im):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for start, end, tests in [
            (0x5a71e20, 0x5a71ed9, [(0x5a71e73, 'add', 'r14, 0x148'),
                                     (0x5a71eae, 'mov', 'qword ptr [rsp + 0x48], r14'),
                                     (0x5a71ec3, 'call', '0x4d55380')]),
            (0x4d55380, 0x4d554f6, [(0x4d553c7, 'lea', 'rsi, [rsp + 0x20]'),
                                     (0x4d553cc, 'call', hex(VA))]),
            (VA, 0x5b72b2e, [(0x5b72847, 'lea', 'rax, [rsi + 0x48]'),
                              (0x5b72886, 'cmp', 'rcx, 3'),
                              (0x5b7288a, 'jne', '0x5b728d0'),
                              (0x5b72917, 'mov', 'edi, 0xa0'),
                              (0x5b72a34, 'je', '0x5b72a10'),
                              (0x5b72aa2, 'mov', 'r8d, 0x28')])]:
        xs = list(md.disasm(im.body(start), start))
        require(im.ends[start] == end == xs[-1].address + xs[-1].size, hex(start))
        print(hex(start), hex(end), len(xs), 'instructions')
        ops = {i.address: (i.mnemonic, i.op_str) for i in xs}
        for site, op, args in tests:
            require(ops[site] == (op, args), hex(site))
            print(hex(site), op, args)
    require(im.operand(0x5a71e3d, 3) == 0x64b8cf0 and
            im.at(0x430c77, 39) == b'node/src/consensus/heartbeat_tracker.rs' and
            struct.unpack('<QII', im.at(0x64b8cf8, 16)) == (39, 208, 39), 'Location')
    expected = {MALLOC: 0x6355830, ERROR: 0x141e264, FREE: 0x635de30, 0x64b8cf0: 0x430c77}
    with NODE.open('rb') as stream:
        elf = ELFFile(stream)
        dyn = elf.get_section_by_name('.rela.dyn')
        slots = {r['r_offset']: r['r_addend'] for r in dyn.iter_relocations()
                 if r['r_info_type'] == 8 and r['r_offset'] in expected}
        require(slots == expected, slots)
        print('RELATIVE', [(hex(a), hex(v)) for a, v in slots.items()])
        plt = elf.get_section_by_name('.rela.plt')
        slot = im.operand(RESUME, 2)
        require(im.at(RESUME, 2) == bytes.fromhex('ff25') and slot == 0x64ee178 and
                any(r['r_offset'] == slot and r['r_info_type'] == 7 and
                    elf.get_section(plt['sh_link']).get_symbol(r['r_info_sym']).name == '_Unwind_Resume'
                    for r in plt.iter_relocations()), 'resume')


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
        typ = 9 if dest in (MALLOC, ERROR, FREE) else 4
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
    for off, _, dest in EDGES[va]:
        wrong = bytearray(linked)
        wrong[off:off+4] = struct.pack('<i', (NEXT if dest != NEXT else CLASSIFY)-va-off-4)
        require(wrong != target and compare(wrong, target, rels)['relocation_qualified'],
                'redirection inside masked bytes')
    print('ten redirected calls pass the masked check and fail placement')
    print(hex(va), len(code), 'bytes', len(masked), 'in fields, mutations and truncation rejected')
    row.update(symbol=name, relocations=rels, destinations=EDGES[va],
               symbols={hex(a): s for a, s in targets.items()}, helpers=helpers)
    return row, targets


def objects(path):
    funcs = {}
    for p in sorted(path.glob('query9.query9*.rcgu.o')):
        for name, code, fields in read_object(p)[0]:
            funcs[name] = None if name in funcs else (code, fields)
    parent, = [n for n in funcs if 'spec_from_iter' in n]
    return funcs, parent


def linked_calls(path, name, obj):
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        table = elf.get_section_by_name('.symtab')
        caller, = table.get_symbol_by_name(name)
        section = elf.get_section(caller['st_shndx'])
        start = caller['st_value']
        off = start - section['sh_addr']
        code = section.data()[off:off+caller['st_size']]
        require(len(code) == len(obj[0]), 'linked extent')
        for field, (_, symbol) in obj[1]:
            if field['kind'] == 4 and symbol != '_Unwind_Resume':
                pos = field['offset']
                callee, = table.get_symbol_by_name(symbol)
                at = start + pos + 4 + struct.unpack_from('<i', code, pos)[0]
                require(code[pos-1] == 0xe8 and at == callee['st_value'], symbol)
                print('local link', hex(start), '+', hex(pos), '->', hex(at), callee['st_size'])


def reserve(im, funcs, name):
    code, fields = funcs[name]
    target = im.body(RESERVE)
    expected = [(19, 9, 'handle_error', ERROR), (96, 4, 'finish_grow', 0x5963650),
                (138, 9, 'handle_error', ERROR)]
    linked = bytearray(code)
    for (r, (_, sym)), (off, kind, label, dest) in zip(fields, expected, strict=True):
        require(label in sym and r == dict(offset=off, width=4, kind=kind, addend=-4) and
                im.operand(RESERVE, off) == dest, label)
        linked[off:off+4] = struct.pack('<i', dest-RESERVE-off-4)
        print('reserve', off, label, hex(dest))
    require(linked == target, 'reserve placements')


def check(base):
    print('RE-008 #3926 node115', SHA)
    im = Image(NODE.read_bytes())
    trace(im)
    funcs, name = objects(base / 'primary')
    root, names = validate(im, VA, funcs, name)
    root["source_offset"] = 0
    linked_calls(base / 'primary/query9', name, funcs[name])
    reserve(im, funcs, names[RESERVE])
    controls = {}
    for mode in ('borrow', 'wide'):
        alt, other = objects(base / mode)
        row = measure(im, VA, alt[other])
        require(not accepted(row) and row['size'] == (764 if mode == 'borrow' else 766), mode)
        print(mode, row['size'], 'bytes',
              len(row['comparison']['non_relocation_difference_offsets'])
              if row['comparison'] else 'unaligned', 'differences outside relocations')
        controls[mode] = row
    print(summarize([root['comparison']]))
    return funcs[name][0], dict(target_sha256=SHA, records=[root], controls=controls)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(HERE.parents[2]).as_posix()
    path, report = packet + '/bodies.bin', packet + '/census.json'
    r, = records
    window = dict(
        id=WINDOW_PREFIX+format(VA, 'x'), component='consensus', dependency='rust-alloc',
        target='node115', label='Vec::from_iter of heartbeat faults (0x5b72830)',
        start=VA, end=r['end'], target_body_sha256=r['target_body_sha256'],
        source_kind='Rust 1.95.0 alloc Vec collector over a reconstructed heartbeat iterator',
        source=dict(path=path, encoding='binary', offset=0, body_sha256=r['source_body_sha256']),
        boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
        relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={path: bodies_sha, report: census_sha})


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
