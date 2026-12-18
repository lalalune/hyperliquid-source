"""Compare the keyed debit with the full node 115 FDE at 0x22e6390."""
import json
from pathlib import Path
import runpy
import struct
import sys

prior = runpy.run_path('research/work-items/RE-007-risk-spot-debit/compare.py')
elf, frame, need, uw, read_build, decode, MD, cs = (prior[k] for k in
    ('elf', 'frame', 'need', 'uw', 'read_build', 'decode', 'MD', 'cs'))
HERE = Path(__file__).resolve().parent
VA = 0x22e6390
LOOKUP = [0x2b6e540, 0x26f8030, 0x26f7480, 0x2dbba80, 0x2423ae0]
CREDIT = LOOKUP + [0x3c003c0]
SUB, ADD = prior['SUB'], prior['ADD']
DEST = (LOOKUP + SUB + CREDIT + SUB + [0x64e4eb0] + CREDIT + SUB
        + [0x2dbaf90, 0x24247b0] + SUB + ADD + [0x6476690, 0x64df830] + ADD*3)
NAMES = dict(zip(LOOKUP, ['4hash17h', '4find17h', 'default_user', 'token_entry', 'default_balance']))
NAMES.update({0x3c003c0: '5track17h', 0x2dbaf90: 'pool_entry', 0x24247b0: 'default_pool',
              0x64e4ea8: 'report', 0x64e4eb0: 'payout', 0x64df830: 'unwrap_failed'})
JUMPS = [(170,192),(174,198),(185,219),(187,833),(196,176),(201,798),(213,833),(231,880),
         (244,263),(285,494),(298,494),(312,494),(485,979),(497,517),(543,732),(700,933),
         (712,732),(775,893),(827,219),(874,237),(928,777),(968,714),(974,732),(1008,491)]
CHECKS = {
    0x22e63be: 'mov rdi, qword ptr [rdi + 0x3a8]', 0x22e63c5: 'mov rsi, qword ptr [r14 + 0x3b0]',
    0x22e642d: 'lea rcx, [rbx + rbp]', 0x22e6431: 'cmp rcx, r15', 0x22e6434: 'setbe al',
    0x22e6437: 'cmp rcx, rbp', 0x22e6456: 'sub r15, rbp', 0x22e6474: 'sub rax, r15',
    0x22e6481: 'sub rbx, r15', 0x22e64aa: 'test rax, rax', 0x22e64b7: 'or rcx, rax',
    0x22e64c5: 'cmp byte ptr [rsi], 0', 0x22e64ef: 'cmovb r12, r15',
    0x22e6558: 'lea rdi, [r14 + 0x590]', 0x22e65aa: 'cmp dword ptr [rsp + 0x10], 1',
    0x22e6655: 'sub r15, r12', 0x22e666c: 'add r14, 0x530',
}


def compare(code, rel, raw):
    src, sj = decode(code)
    dst, tj = decode(raw)
    need(tj == JUMPS, 'target branches')
    ins = {VA+i.address: i for i in dst}
    for pc, text in CHECKS.items():
        need(pc in ins and ins[pc].mnemonic+' '+ins[pc].op_str == text, 'route')
    rows = [[i for i in seq if i.mnemonic == 'call' or 'rip' in i.op_str] for seq in (src, dst)]
    refs = []
    for a, b, r, dest in zip(*rows, rel, DEST, strict=True):
        off = a.address+(a.disp_offset or a.imm_offset)
        target = b.address+(b.disp_offset or b.imm_offset)
        need(off == r['offset'] and r['width'] == 4 and r['addend'] == -4, 'field')
        need(code[off:off+4] == bytes(4) and a.mnemonic == b.mnemonic, 'operation')
        need(VA+target+4+struct.unpack_from('<i', raw, target)[0] == dest, 'destination')
        if dest in NAMES:
            need(NAMES[dest] in r['symbol'] and b.mnemonic == 'call', 'call')
            need(r['kind'] == (9 if 'rip' in b.op_str else 4), 'call relocation')
        else:
            need(b.mnemonic == 'lea' and r['kind'] == 2 and '.data.rel.ro' in r['symbol'], 'location')
        refs.append(dict(**r, target_offset=target, destination=dest))
    return refs, sj


def main():
    root = Path(sys.argv[1])
    a, b, control = [read_build(root/name, 'track') for name in ('a', 'b', 'array')]
    t = elf.Target()
    node = uw.load_target()
    print('RE-007 #3916 risk node 115', elf.TARGET_SHA256, 'Capstone', cs.__version__)
    code, rel, path = a['split']
    need((code, rel) == b['split'][:2] and len(code) == 1044, 'builds')
    need(t.fde_extent(VA) == 1013, 'extent')
    raw = t.read(VA, 1013)
    print('target', hex(VA), hex(VA+len(raw)), elf.sha(raw))
    for start, blob in [(VA, raw), (0, code)]:
        for i in MD.disasm(blob, start):
            print(hex(i.address), i.bytes.hex(), (i.mnemonic+' '+i.op_str).rstrip())
    start = 0x2c25160
    end = start+t.fde_extent(start)
    caller = {i.address: i for i in MD.disasm(t.read(start, end-start), start)}
    call = caller[0x2c2620c]
    need(call.bytes[0] == 0xe8 and call.operands[0].imm == VA, 'caller')
    print('caller', hex(start), hex(end))
    for pc, i in caller.items():
        if 0x2c261c0 <= pc <= call.address:
            print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
    sec = t.secs[".rela.dyn"]
    links = {a:b for a,k,b in struct.iter_unpack("<QQq",elf.rodata(t,sec["addr"],sec["size"])) if k==8}
    for slot,callee in [(0x64e4ea8,0x4524e40),(0x64e4eb0,0x3d4e900),(0x64df830,0x1680c10)]:
        need(links[slot]==callee,"slot")
        print("slot",hex(slot),hex(callee))
    for v,name,line,col in [(0x6487478,b"l1/src/qtys/impl_wei.rs",6,1),
                            (0x6487460,b"l1/src/qtys/mod.rs",835,1),
                            (0x6476690,b"l1/src/spot_clearinghouse/types.rs",159,50)]:
        need(elf.rodata(t,links[v],len(name))==name,"filename")
        need(elf.rodata(t,v+8,16)==struct.pack("<QII",len(name),line,col),"line")
        print("location",hex(v),name,line,col)
    lookup = LOOKUP[1]
    need(t.fde_extent(lookup) == 368, 'lookup FDE')
    key_ops = {lookup+i.address: i for i in decode(t.read(lookup, 368))[0]}
    for pc, expected in [
            (0x26f80c6, 'imul r8, r8, 0x70'), (0x26f80ca, 'movdqu xmm3, xmmword ptr [rcx]'),
            (0x26f80ce, 'movdqu xmm4, xmmword ptr [r10 + r8 + 0x58]'),
            (0x26f80d5, 'pcmpeqb xmm4, xmm3'), (0x26f80d9, 'movd xmm3, dword ptr [rcx + 0x10]'),
            (0x26f80de, 'movd xmm5, dword ptr [r10 + r8 + 0x68]'),
            (0x26f80e5, 'pcmpeqb xmm5, xmm3'), (0x26f80e9, 'pand xmm5, xmm4'),
            (0x26f80ed, 'pmovmskb r8d, xmm5'), (0x26f80f5, 'cmp r8d, 0xffff')]:
        op = key_ops[pc]
        need(op.mnemonic+' '+op.op_str == expected, 'key equality')
        print(hex(pc), op.bytes.hex(), expected)
    fields, branches = compare(code, rel, raw)
    print('target jumps', JUMPS, 'source jumps', branches)
    for r in fields:
        print(r['offset'], r['target_offset'], r['symbol'], hex(r['destination']))
    fa, ft = frame(path, 'split'), node.frame(VA)
    need(fa == frame(b['split'][2], 'split') and fa['range'] == len(code) and ft['range'] == len(raw), 'frames')
    print('source and target CFA', fa['cfa'].hex(), ft['cfa'].hex(), 'FDE', hex(ft['fde']))
    ins = {i.address: i for i in decode(raw)[0]}
    controls = [r['target_offset'] for r in fields]+[a+ins[a].imm_offset for a, _ in JUMPS]
    controls += [pc-VA+ins[pc-VA].size-1 for pc in CHECKS]
    for off in controls:
        bad = bytearray(raw)
        bad[off] ^= 1
        try:
            compare(code, rel, bytes(bad))
        except (ValueError, cs.CsError):
            continue
        raise ValueError(f'accepted change at {off}')
    print('mutations rejected', len(controls))
    helpers = {}
    for name, va, dests in [('4hash17h', 0x2b6e540, [0x2b41610]), ('5write17h', 0x2b41610, []),
                            ('5track17h', 0x3c003c0, prior['TARGETS'])]:
        sym, = [s for s in a if name in s]
        body, edges, obj = a[sym]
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
        print('source', body.hex())
        print('target', target.hex())
        helpers[hex(va)] = dict(raw_equal=equal, size=size, fields=edges, destinations=dests,
                                source=elf.sha(body), target=elf.sha(target))
        if name == '4hash17h':
            need('5write17h' in edges[0]['symbol'] and edges[0]['kind'] == 4
                 and edges[0]['offset'] == 0x75, 'single write')
            other, records, _ = control[sym]
            need(len(records) == 2 and all('5write17h' in r['symbol'] for r in records), 'array writes')
            for label, buf in [('single', body), ('array', other)]:
                print(label, len(buf), elf.sha(buf))
                for i in MD.disasm(buf, 0):
                    if i.address < 0xa0:
                        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    r = dict(target='node115', target_sha256=elf.TARGET_SHA256, start=VA, end=VA+len(raw), fde=ft['fde'],
             symbol='split', source_length=len(code), source_body_sha256=elf.sha(code),
             target_body_sha256=elf.sha(raw), caller=call.address, fields=fields, helpers=helpers,
             source_jumps=branches, target_jumps=JUMPS, controls=controls, status='extent-mismatch')
    for name, blob in [('split.bin', code), ('records.json', (json.dumps(r, indent=2)+'\n').encode())]:
        if sys.argv[2:] == ['--write']:
            (HERE/name).write_bytes(blob)
        need((HERE/name).read_bytes() == blob, name)
        print(name, elf.sha(blob))


if __name__ == '__main__':
    main()
