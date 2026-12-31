"""Compare the keyed debit with the full node 115 FDE at 0x22e6390."""
import json
from pathlib import Path
import runpy
import struct
import sys

prior = runpy.run_path('research/work-items/RE-007-risk-spot-debit/compare.py')
elf, frame, need, uw, read_build, debit, MD, cs = (prior[k] for k in
    ('elf', 'frame', 'need', 'uw', 'read_build', 'debit', 'MD', 'cs'))
HERE = Path(__file__).resolve().parent
VA = 0x22e6390
SIZE = 1013
LOOKUP = [0x2b6e540, 0x26f8030, 0x26f7480, 0x2dbba80, 0x2423ae0]
CREDIT = LOOKUP + [0x3c003c0]
SUB, ADD, SLOTS = prior['SUB'], prior['ADD'], prior['SLOTS']
DEST = (LOOKUP + SUB + CREDIT + SUB + [0x64e4eb0] + CREDIT + SUB
        + [0x2dbaf90, 0x24247b0] + SUB + ADD + [0x6476690, 0x64df830] + ADD*3)
NAMES = dict(zip(LOOKUP, ['4hash17h', '4find17h', 'default_user', 'token_entry', 'default_balance']))
NAMES.update({0x3c003c0: 'track', 0x2dbaf90: 'pool_entry', 0x24247b0: 'default_pool',
              0x64e4ea8: 'report', 0x64e4eb0: 'payout', 0x64df830: 'unwrap_failed'})
KEY_OPS = [(0x26f80c6, 'imul r8, r8, 0x70'), (0x26f80ca, 'movdqu xmm3, xmmword ptr [rcx]'),
           (0x26f80ce, 'movdqu xmm4, xmmword ptr [r10 + r8 + 0x58]'),
           (0x26f80d5, 'pcmpeqb xmm4, xmm3'), (0x26f80d9, 'movd xmm3, dword ptr [rcx + 0x10]'),
           (0x26f80de, 'movd xmm5, dword ptr [r10 + r8 + 0x68]'),
           (0x26f80e5, 'pcmpeqb xmm5, xmm3'), (0x26f80e9, 'pand xmm5, xmm4'),
           (0x26f80ed, 'pmovmskb r8d, xmm5'), (0x26f80f5, 'cmp r8d, 0xffff')]


def compare(code, rel, raw):
    """Whole extent comparison, then the observed destination of every operand."""
    result = elf.bp.compare(code, raw, elf.strip(rel))
    need(result['relocation_qualified'], 'text outside relocations')
    fields = []
    for r, dest in zip(rel, DEST, strict=True):
        off = r['offset']
        need(r['width'] == 4 and r['addend'] == -4 and code[off:off+4] == bytes(4), 'field')
        need(VA+off+4+struct.unpack_from('<i', raw, off)[0] == dest, 'destination')
        if dest in NAMES:
            need(NAMES[dest] in r['symbol'], 'call')
            need(r['kind'] == (9 if dest in SLOTS else 4), 'call relocation')
        else:
            need(r['kind'] == 2 and '.data.rel.ro' in r['symbol'], 'location')
        fields.append(dict(**r, target=dest))
    return result, fields


def main():
    root = Path(sys.argv[1])
    a, b, control = [read_build(root/name, 'track') for name in ('a', 'b', 'array')]
    (code, rel, first), (again, links_b, second) = [debit(root/x/'debit') for x in 'ab']
    t = elf.Target()
    node = uw.load_target()
    print('RE-007 #3916 risk node 115', elf.TARGET_SHA256, 'Capstone', cs.__version__)
    need((code, rel) == (again, links_b) and len(code) == SIZE, 'builds')
    need(t.fde_extent(VA) == SIZE, 'extent')
    raw = t.read(VA, SIZE)
    print('source', code.hex())
    print('target', raw.hex())
    start = 0x2c25160
    end = start+t.fde_extent(start)
    caller = {i.address: i for i in MD.disasm(t.read(start, end-start), start)}
    call = caller[0x2c2620c]
    need(call.bytes[0] == 0xe8 and call.operands[0].imm == VA, 'caller')
    print('caller', hex(start), hex(end))
    for pc, i in caller.items():
        if 0x2c261c0 <= pc <= call.address:
            print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
    sec = t.secs['.rela.dyn']
    links = {a: b for a, k, b in struct.iter_unpack('<QQq', elf.rodata(t, sec['addr'], sec['size'])) if k == 8}
    for slot, callee in [(0x64e4ea8, 0x4524e40), (0x64e4eb0, 0x3d4e900), (0x64df830, 0x1680c10)]:
        need(links[slot] == callee, 'slot')
        print('slot', hex(slot), hex(callee))
    for v, name, line, col in [(0x6487478, b'l1/src/qtys/impl_wei.rs', 6, 1),
                               (0x6487460, b'l1/src/qtys/mod.rs', 835, 1),
                               (0x6476690, b'l1/src/spot_clearinghouse/types.rs', 159, 50)]:
        need(elf.rodata(t, links[v], len(name)) == name, 'filename')
        need(elf.rodata(t, v+8, 16) == struct.pack('<QII', len(name), line, col), 'line')
        print('location', hex(v), name, line, col)
    find = LOOKUP[1]
    need(t.fde_extent(find) == 368, 'lookup FDE')
    ops = {i.address: i for i in MD.disasm(t.read(find, 368), find)}
    for pc, expected in KEY_OPS:
        need(ops[pc].mnemonic+' '+ops[pc].op_str == expected, 'key equality')
        print(hex(pc), ops[pc].bytes.hex(), expected)
    result, fields = compare(code, rel, raw)
    print('raw equal', result['raw_equal_bytes'], 'equal outside relocations',
          result['equal_non_relocation_bytes'], 'of', result['non_relocation_bytes'])
    for r in fields:
        print(r['offset'], r['symbol'], hex(r['target']))
    fa, fb = [frame(p, 'split') for p in (first, second)]
    ft = node.frame(VA)
    need(fa == fb and uw.cause(fa, ft) in ('equal', 'padding'), 'unwind')
    print('FDE', hex(ft['fde']), 'CIE', ft['cie'].hex(), 'CFA', fa['cfa'].hex(), ft['cfa'].hex(), uw.cause(fa, ft))
    for bit in range(8*SIZE):
        bad = bytearray(raw)
        bad[bit//8] ^= 1 << bit % 8
        try:
            compare(code, rel, bytes(bad))
        except ValueError:
            continue
        raise ValueError(f'control escaped at bit {bit}')
    for shift in (-1, 1):
        need(t.read(VA+shift, SIZE) != raw, 'shift')
    print('mutations rejected', 8*SIZE, 'relocated bytes', 4*len(rel), 'shifts 2')
    helpers = {}
    for name, va, dests in [('4hash17h', 0x2b6e540, [0x2b41610]), ('5write17h', 0x2b41610, []),
                            ('5track17h', 0x3c003c0, prior['TARGETS'])]:
        sym, = [s for s in a if name in s]
        body, edges, _ = a[sym]
        size = t.fde_extent(va)
        target = t.read(va, size)
        need(len(body) == size and (body, edges) == b[sym][:2], 'helper')
        placed = bytearray(body)
        for field, dest in zip(edges, dests, strict=True):
            off = field['offset']
            need(field['width'] == 4 and field['addend'] == -4 and body[off:off+4] == bytes(4), 'RELA')
            struct.pack_into('<i', placed, off, dest-va-off-4)
        need(placed == target, 'placement')
        equal = sum(x == y for x, y in zip(body, target))
        print(sym, hex(va), equal, size, 'RELA', len(edges), 'placed equal')
        helpers[hex(va)] = dict(raw_equal=equal, size=size, fields=edges, destinations=dests,
                                source=elf.sha(body), target=elf.sha(target))
        if name == '4hash17h':
            need('5write17h' in edges[0]['symbol'] and edges[0]['kind'] == 4
                 and edges[0]['offset'] == 0x75, 'single write')
            other, records, _ = control[sym]
            need(len(records) == 2 and all('5write17h' in r['symbol'] for r in records), 'array writes')
            print('single write', len(body), elf.sha(body), 'array writes', len(other), elf.sha(other))
    doc = dict(target='node115', sha256=elf.TARGET_SHA256, records=[dict(
        start=VA, end=VA+SIZE, fde=ft['fde'], symbol='split', size=len(code), source_offset=0,
        source_body_sha256=elf.sha(code), target_body_sha256=elf.sha(raw), relocations=fields)],
        caller=call.address, helpers=helpers)
    for name, blob in [('bodies.bin', code), ('records.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if sys.argv[2:] == ['--write']:
            (HERE/name).write_bytes(blob)
        need((HERE/name).read_bytes() == blob, name)
        print(name, elf.sha(blob))


if __name__ == '__main__':
    main()
