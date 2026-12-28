#!/usr/bin/env python3
"""RE-010 #3924, static verification of #115 net_child_vault_positions.

By default consume retained rustc output. --rebuild compiles fresh objects twice
and runs only independent Rust fixtures. --write regenerates the packet records
and its single component shard after the full rebuild.
"""
import argparse
import csv
import json
import platform
import struct

import capstone
from capstone import x86

from build import HERE, ROOT, FILES, REV, frames, frame_values, rebuild
from byte_progress import compare, digest, loads_evidence, require, summarize

P = HERE.relative_to(ROOT)
SHARD = ROOT / 'research/byte-windows/action-dispatch-ad23-childvault.json'
INVENTORY = HERE.parent / 'RE-010-node115-action-entry-inventory/entries.tsv'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NAME = 'net_child_vault_positions'
# Outer router and jump table, inner router and jump table, wrapper,
# wrapper CALL, complete handler FDE, size, final action callee.
COPIES = {
    'central': (0x2bda7c0, 0x609f00, 0x2bdbaa0, 0x60a360, 0x2c07730, 0x2c07a6d,
                0x273f660, 1720, 0x2bde720),
    'timed': (0x54a3a00, 0x92688c, 0x55f99b0, 0x927b08, 0x5529670, 0x5529cc4,
              0x534a630, 1590, 0x54a7160),
    'recording': (0x54a2f90, 0x92671c, 0x55faa80, 0x927c78, 0x55501b0, 0x5550804,
                  0x5349ff0, 1590, 0x54a7c70),
}
GOT = {0x64e5b38: 0x46aac00, 0x64df830: 0x1680c10, 0x64df6a0: 0x1680c30, 0x64df4c0: 0x1680cab}
LOCATIONS = {0x642fbc0: 0x43a956, 0x64304c0: 0x4449e9, 0x64a3718: 0x43a956, 0x64a3eb8: 0x4449e9,
             0x64a2068: 0x43a956, 0x648b990: 0x434c18}
VTABLE = {0x648c5f8: 0x44e0810, 0x648c610: 0x46ef6d0}
PLT = 0x63f0a50
DROP = 'drop_in_place$LT$resolver..Error'
MAP_DROP = 'ops..drop..Drop$GT$4drop17h'
OPTION = '6option13unwrap_failed'
CLEANUP = '16panic_in_cleanup'
NET = '5probe3net17h'


def plan(copy):
    """Independent expectations for offset, ELF kind, symbol fragment and destination."""
    net = COPIES[copy][-1]
    if copy == 'central':
        fields = [
            (0x132, 4, '12insert_entry17h', 0x26dbd40),
            (0x2c2, 9, '8resolver6market17h', 0x64e5b38),
            (0x323, 4, DROP, 0x44e0810),
            (0x457, 4, '10dying_next17h', 0x2444c50),
            (0x4a2, 4, '13clone_subtree17h', 0x245e760),
            (0x5d6, 4, NET, net),
            (0x63b, 2, 'anon.', 0x64304c0), (0x641, 9, OPTION, 0x64df830),
            (0x64a, 2, 'anon.', 0x642fbc0), (0x650, 9, OPTION, 0x64df830)]
        tail, drop = 0x660, 0x2476150
    else:
        fields = [
            (0x282, 9, '8resolver6market17h', 0x64e5b38),
            (0x2e3, 4, DROP, 0x44e0810),
            (0x30a, 4, '6insert17h', 0x51d4920),
            (0x477, 4, '10dying_next17h', 0x51e1590),
            (0x4b8, 4, '13clone_subtree17h', 0x521b4d0),
            (0x52b, 4, NET, net),
            (0x5a8, 2, 'anon.', 0x64a3718), (0x5ae, 9, OPTION, 0x64df830),
            (0x5b7, 2, 'anon.', 0x64a3eb8), (0x5bd, 9, OPTION, 0x64df830),
            (0x5c6, 2, 'anon.', 0x64a2068), (0x5cc, 9, OPTION, 0x64df830)]
        tail, drop = 0x5dc, 0x5242320
    return fields + [
        (tail, 2, 'rodata.', 0x7d3212),
        (tail + 7, 2, 'rel.ro.', 0x648c5f8),
        (tail + 14, 2, 'rel.ro.', 0x648b990),
        (tail + 30, 9, '6result13unwrap_failed', 0x64df6a0),
        (tail + 45, 4, DROP, 0x44e0810),
        (tail + 53, 9, CLEANUP, 0x64df4c0),
        (tail + 70, 4, MAP_DROP, drop),
        (tail + 78, 4, '_Unwind_Resume', PLT),
        (tail + 84, 9, CLEANUP, 0x64df4c0)]


def read(image, section, address, length):
    sec = image.secs[section]
    off = image._offset(section, address)
    require(off + length <= sec['offset'] + sec['size'], 'section overrun')
    return image.data[off:off + length]


def native(image, start):
    return read(image, '.text', start, image.fdes[start]['end'] - start)


def decode(image, start):
    raw = native(image, start)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    code = list(decoder.disasm(raw, start))
    require(sum(i.size for i in code) == len(raw), f'incomplete FDE decode {start:#x}')
    return code


def calls(i, target):
    return i.mnemonic == 'call' and i.operands[0].type == x86.X86_OP_IMM and i.operands[0].imm == target


def route(image, router, table, destination, inner):
    code = decode(image, router)
    positions = {i.address: k for k, i in enumerate(code)}
    ref, = [i.address for i in code if i.mnemonic == 'lea' and i.operands[1].mem.base == x86.X86_REG_RIP
            and i.address + i.size + i.disp == table]
    # lea rax,[rip+disp32]; movsxd rcx,[rax+rcx*4]; add rcx,rax; jmp rcx
    jump = read(image, '.text', ref, 16)
    require(jump[:3] == bytes.fromhex('488d05') and jump[7:] == bytes.fromhex('48630c884801c1ffe1'),
            'signed router')
    cells = struct.unpack('<92i', read(image, '.rodata', table, 368))
    require(all(table + disp in positions for disp in cells), 'router landing')
    first = positions[table + cells[13]]
    path = code[first:first + (10 if inner else 6)]
    require(calls(path[-1], destination), 'slot 13 destination')
    require(path[0].mnemonic == 'add' and path[0].op_str == ('r12, 8' if inner else 'r15, 8'),
            'payload starts eight bytes into action')
    if inner:
        require([i.mnemonic for i in path[1:-1]] ==
                ['mov', 'mov', 'movups', 'movaps', 'lea', 'mov', 'mov', 'mov'], 'inner argument setup')
        require(path[1].operands[1].size == 4 and path[1].disp == 16 and path[3].operands[1].size == 16
                and path[3].disp == 0 and path[6].op_str == 'rdx, rsp' and path[7].op_str == 'rsi, r12',
                'inner 20-byte copy')
    else:
        require(path[-2].op_str == 'rcx, r15', 'outer payload')
    return dict(router=hex(router), table=hex(table), reference=hex(ref), dispatch_hex=jump.hex(),
                landing=hex(path[0].address), call=hex(path[-1].address),
                path_hex=b''.join(i.bytes for i in path).hex(), destination=hex(destination))


def routes(image, copy):
    out, tab, inner, second, wrapper, call, start, size, _ = COPIES[copy]
    with INVENTORY.open() as f:
        row, = [r for r in csv.DictReader(f, delimiter='\t') if r['copy'] == copy and r['index'] == '13']
    require((row['variant'], int(row['wrapper_va'], 16), int(row['wrapper_bytes']),
             int(row['handler_va'], 16), int(row['handler_bytes'])) ==
            (NAME, wrapper, len(native(image, wrapper)), start, size), 'inventory mismatch')
    code = decode(image, wrapper)
    ix, = [j for j, i in enumerate(code) if calls(i, start)]
    block = code[ix-8:ix+1]
    require(block[-1].address == call and block[0].operands[1].size == 4 and block[0].disp == 16
            and block[2].operands[1].size == 16 and block[2].disp == 0 and block[4].mnemonic == 'lea'
            and block[4].operands[0].reg == x86.X86_REG_RDX and block[4].disp == block[3].disp
            and block[4].disp + 16 == block[1].disp, 'wrapper 20-byte copy')
    return dict(index=13, variant=NAME, outer=route(image, out, tab, wrapper, False),
                wrapper=hex(wrapper), wrapper_end=hex(image.fdes[wrapper]['end']), call=hex(call),
                setup_hex=b''.join(i.bytes for i in block).hex(),
                inner=route(image, inner, second, start, True))


def dynamic(image):
    """Check the exact RELATIVE slots and the _Unwind_Resume PLT entry."""
    expected = {**LOCATIONS, **VTABLE, **GOT}
    sec = image.secs['.rela.dyn']
    data = read(image, '.rela.dyn', sec['address'], sec['size'])
    records = [(at, info, add) for at, info, add in struct.iter_unpack('<QQq', data) if at in expected]
    require(sorted(records) == sorted((at, 8, dest) for at, dest in expected.items()), 'RELATIVE slot')
    for va, dest in GOT.items():
        require(read(image, '.got', va, 8) == bytes(8) and dest in image.fdes, 'GOT referent')
    jump = read(image, '.plt', PLT, 6)
    at = PLT + 6 + struct.unpack_from('<i', jump, 2)[0]
    require(jump[:2] == b'\xff\x25' and at == 0x64ee178, 'unwind PLT jump')
    sec = image.secs['.rela.plt']
    tab = read(image, '.rela.plt', sec['address'], sec['size'])
    (info, add), = [(i, a) for slot, i, a in struct.iter_unpack('<QQq', tab) if slot == at]
    names = list(image._symtab('.dynsym', '.dynstr'))
    require(info & 0xffffffff == 7 and add == 0 and names[info >> 32][0] == '_Unwind_Resume',
            'unwind jump slot')
    return dict(relative={hex(k): hex(v) for k, v in expected.items()}, unwind_resume_slot=hex(at))


def check_data(image, item, dest, destructor):
    raw, sub = bytes.fromhex(item['data_hex']), item['fields']
    if dest == 0x7d3212:
        require(sub == {} and len(raw) == 43 and raw == read(image, '.rodata', dest, 43), 'unwrap message')
        return
    size = 32 if dest == 0x648c5f8 else 24
    require(raw == read(image, '.data.rel.ro', dest, size), 'raw data item')
    if size == 32:
        require(set(sub) == {'0', '24'} and sub['0'] == destructor and
                'resolver..Error$u20$as$u20$core..fmt..Debug' in sub['24'], 'Error vtable roles')
    else:
        n = struct.unpack_from('<Q', raw, 8)[0]
        require(set(sub) == {'0'} and sub['0'].encode() == read(image, '.rodata', LOCATIONS[dest], n),
                'Location path')


def place(body, start, relocations, expected):
    require(len(relocations) == len(expected), 'relocation count')
    result = bytearray(body)
    symbols = {}
    for field, (off, kind, name, dest) in zip(relocations, expected, strict=True):
        symbol = field['symbol']
        require((field['offset'], field['kind'], field['width'], field['addend']) == (off, kind, 4, -4)
                and name in symbol, f'field {off:#x} symbol or layout')
        require(symbols.setdefault(symbol, dest) == dest, 'inconsistent symbol use')
        require(body[off:off+4] == bytes(4), 'compiler operand')
        struct.pack_into('<i', result, off, dest + field['addend'] - (start + off))
    return bytes(result)


def bindings(image, code, row, expected):
    """Verify each rebased operand against its actual instruction, including all data LEAs."""
    start = code[0].address
    by_end = {i.address + i.size: i for i in code}
    require(sum(i.mnemonic == 'call' for i in code) == sum(k in (4, 9) for _, k, _, _ in expected),
            'unexpected call')
    data = row['referenced_data']
    drop = next(f['symbol'] for f in row['relocations'] if DROP in f['symbol'])
    require(set(data) == {hex(o) for o, k, _, _ in expected if k == 2}, 'data fields')
    require(set(row['compiled_callee_sizes']) ==
            {hex(o) for o, k, _, d in expected if k == 4 and d != PLT}, 'compiled callees')
    bound = {}
    for off, kind, _, dest in expected:
        ins = by_end[start + off + 4]
        if kind == 4:
            require(ins.imm_size == 4 and calls(ins, dest), 'direct call')
        else:
            op = ins.operands[-1]
            require(ins.mnemonic == ('lea' if kind == 2 else 'call') and op.type == x86.X86_OP_MEM and
                    op.mem.base == x86.X86_REG_RIP and ins.disp_size == 4 and
                    ins.address + ins.size + ins.disp == dest, 'RIP operand')
        if kind == 2:
            check_data(image, data[hex(off)], dest, drop)
        if kind == 4 and dest != PLT:
            require(dest in image.fdes, 'direct callee FDE')
        bound[hex(off)] = hex(dest)
    return bound


def match(body, target, start, relocations, expected):
    placed = place(body, start, relocations, expected)
    require(placed == target, 'placed bytes differ')
    scores = compare(body, target, relocations)
    require(scores['relocation_qualified'], 'non-relocation difference')
    return scores


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError(f'accepted corrupted input to {fn.__name__}')


def controls(body, target, start, relocations, expected):
    # Use the same complete-body matcher as the positive path. Correct
    # placement must detect flips even inside the normalized operands.
    for i in range(len(target)):
        bad = bytearray(target)
        for bit in range(8):
            bad[i] = target[i] ^ (1 << bit)
            reject(match, body, bad, start, relocations, expected)
    for i, field in enumerate(relocations):
        for change in (dict(width=8), dict(addend=0), dict(kind=42), dict(offset=0), dict(symbol='other')):
            edited = list(relocations)
            edited[i] = dict(field, **change)
            reject(match, body, target, start, edited, expected)
    reject(match, body[:-1], target, start, relocations, expected)
    reject(match, body, target, start+1, relocations, expected)
    other = 0x54a7c70 if start == 0x534a630 else 0x54a7160
    swapped = [(o, k, n, other if n == NET else d) for o, k, n, d in expected]
    wrong = place(body, start, relocations, swapped)
    require(wrong != target and compare(wrong, target, relocations)['relocation_qualified'],
            'wrong net target must fail placement despite matching outside fields')
    reject(match, body, target, start, relocations, swapped)
    return dict(placement_bit_flips=len(body)*8, relocation_mutations=len(relocations)*5, wrong_net=hex(other),
                wrong_net_differences=[i for i, (x, y) in enumerate(zip(wrong, target)) if x != y])


def measure(image, row, offset):
    copy = row['copy']
    start, size, _ = COPIES[copy][-3:]
    target = native(image, start)
    body = bytes.fromhex(row.pop('source_hex'))
    require(size == len(target) == len(body) and row['symbol'].startswith('_ZN5probe6handle17h'),
            'body extent or name')
    rel, expected = row['relocations'], plan(copy)
    scores = match(body, target, start, rel, expected)
    frame = image.frame(start)
    require(frame_values(frame) == row['compiled_frame'], 'frame, personality or exception table')
    code = decode(image, start)
    assigned = bindings(image, code, row, expected)
    if copy == 'central':
        negative = row['plain_iterator']
        alt = bytes.fromhex(negative['source_hex'])
        candidate = place(alt, start, negative['relocations'], expected)
        counter = compare(alt, target, negative['relocations'])
        require(candidate != target and counter['non_relocation_difference_offsets'] == [0x3d8, 0x3d9, 0x3de],
                'plain iterator control')
        reject(match, alt, target, start, negative['relocations'], expected)
        row['plain_iterator_comparison'] = counter
    row.update(start=start, end=start + size, file_offset=image._offset('.text', start),
               source_offset=offset, instructions=len(code), source_body_sha256=digest(body),
               target_body_sha256=digest(target), target_hex=target.hex(), assigned=assigned,
               routes=routes(image, copy), fde=hex(frame['fde']), cie=hex(frame['cie_va']),
               lsda=hex(frame['lsda_va']), target_frame=frame_values(frame), sites=frame['sites'],
               comparison=scores, placed_equal_bytes=size, controls=controls(body, target, start, rel, expected))
    print(f"{copy} {start:#x}..{start+size:#x}, {len(code)} instructions, "
          f"{scores['raw_equal_bytes']}/{size} raw, {scores['equal_non_relocation_bytes']}/"
          f"{scores['non_relocation_bytes']} outside {len(rel)} fields, {size}/{size} placed. "
          f"Frame equal with {len(frame['sites'])} LSDA sites. Both slot-13 routes verified.")
    return body


def registered(i, row):
    start, end = row['start'], row['end']
    records = str(P / 'records.json')
    return dict(id=f'node115-i3924-action-dispatch-childvault-{start:x}',
                label=f"Action dispatch {row['copy']} {NAME} handler ({start:#x})",
                component='action-dispatch', target='node115', start=start, end=end,
                source_kind='first-party clean-room rebuild', evidence=records,
                boundary_basis='Complete #115 FDE and rustc 1.95.0 STT_FUNC, equal CIE, CFA and LSDA',
                source=dict(path=str(P / 'rebuilt.hex'), encoding='hex', offset=row['source_offset'],
                            length=end-start, body_sha256=row['source_body_sha256']),
                target_body_sha256=row['target_body_sha256'],
                relocations=dict(path=records, pointer=['records', i, 'relocations']))


def recorded():
    archive = loads_evidence((HERE / 'records.json').read_bytes())
    raw = bytes.fromhex((HERE / 'rebuilt.hex').read_text(encoding="utf-8"))
    rows = []
    offset = 0
    for row in archive['records']:
        copy = row['copy']
        size = COPIES[copy][-2]
        inp = {k: row[k] for k in ('symbol', 'copy', 'referenced_data', 'compiled_frame',
                                   'compiled_callee_sizes', 'relocations')}
        if copy == 'central':
            inp['plain_iterator'] = row['plain_iterator']
        inp['source_hex'] = raw[offset:offset+size].hex()
        rows.append(inp)
        offset += size
    require(offset == len(raw), 'extra excerpt bytes')
    return rows


def verify(image, rows, write):
    require([r['copy'] for r in rows] == list(COPIES), 'expected all three copies in order')
    slots = dynamic(image)
    data = bytearray()
    for row in rows:
        data.extend(measure(image, row, len(data)))
    callees = {dest for copy in COPIES for _, kind, _, dest in plan(copy) if kind == 4 and dest != PLT}
    callees.update(GOT.values())
    callees.update(VTABLE.values())
    targets = {hex(v): dict(size=len(native(image, v)), sha256=digest(native(image, v))) for v in sorted(callees)}
    inputs = [HERE / f for f in [*FILES, 'build.py', 'verify.py']] + [INVENTORY]
    totals = summarize([r['comparison'] for r in rows])
    require((totals['bytes'], totals['raw_equal_bytes'], totals['equal_non_relocation_bytes']) ==
            (4900, 4659, 4656), 'totals')
    proof = dict(target_sha256=SHA, rustc_commit=REV,
                 inputs={str(f.relative_to(ROOT)): digest(f.read_bytes()) for f in inputs},
                 slots=slots, target_callees=targets, records=rows, totals=totals)
    shard = dict(schema_version=1, windows=[registered(i, row) for i, row in enumerate(rows)])
    print('All 61 operands, referenced data, GOT referents and _Unwind_Resume binding verified.')
    print('Rejected 39,200 bit flips, 305 relocation edits, six extent/origin edits, three wrong net calls and the plain iterator.')
    print('Plain central iterator differs at +0x3d8, +0x3d9, +0x3de.')
    for path, result in [
            (HERE / 'records.json', json.dumps(proof, indent=1, sort_keys=True) + '\n'),
            (HERE / 'rebuilt.hex', data.hex() + '\n'),
            (SHARD, json.dumps(shard, separators=(',', ':')) + '\n')]:
        if write:
            path.write_bytes(result.encode())
        require(path.read_bytes() == result.encode(), 'retained record mismatch: ' + path.name)
        print(path.name, digest(result.encode()))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rebuild', action='store_true', help='two Linux rustc builds and synthetic tests')
    parser.add_argument('--write', action='store_true', help='rebuild and regenerate the records and shard')
    args = parser.parse_args()
    image = frames.load_target()
    require(frames.SHA256 == SHA, 'node #115 SHA-256')
    print(HERE.name, SHA, platform.system(), platform.machine(), 'Python', platform.python_version(),
          'Capstone', capstone.__version__, flush=True)
    verify(image, rebuild(COPIES) if args.rebuild or args.write else recorded(), args.write)
