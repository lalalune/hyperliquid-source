"""RE-012. Verify #115 incoming typed reads and two decoder error paths offline."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
from replay import SHA256, Units, compare, displacement, image, require, row, sha, stable, summarize
from verify import check_switch, jump_offsets

POLL, ERROR, RPC = 0x2b79e30, 0x2b7a0b0, 0x5ab25f0
READ, DECODE, VALUE = 0x2b788e0, 0x2700010, 0x2ce1590
SCALAR = 0x2cd79c0
FRAME, HEADER, BODY = 0x2ac3470, 0x2aaa0e0, 0x2aa8ca0
FORMAT, RFORMAT, DROP, RDROP = 0x2b41590, 0x5aa9050, 0x2ab3d30, 0x5a4c4c0
IO, RIO, MSG, RMSG = 0x2ab0780, 0x5a4b8f0, 0x2a02000, 0x4ece230
FREE, UNWIND, ABORT = 0x64df4a0, 0x63f0a50, 0x64df4c0
SWITCH, LOCATION, DISPLAY = 0x604c9c, 0x644aff0, 0x64e1940
INDIRECT = {
    FREE: ('_rjem_sdallocx', 0x635de30), ABORT: ('panic_in_cleanup', 0x1680cab),
    DISPLAY: ('DecodeError$u20$as$u20$core..fmt..Display', 0x1609a70),
    0x64df6e8: ('6format12format_inner', 0x141e3a0),
    0x64e1360: ('34panic_const_async_fn_resumed_panic', 0x1681e80),
    0x64e1368: ('28panic_const_async_fn_resumed', 0x1681e60),
}
TEXT = {
    0x444d6d: b'\x16TcpRead::bincode err: \xc0\0',
    0x43b14b: b'-TcpClient::read_bincode_response decode err: \xc0\0',
}
LINKS = {
    POLL: [SWITCH, READ, HEADER, BODY, FREE, DECODE, FREE, ERROR, LOCATION, 0x64e1360,
           LOCATION, 0x64e1368, FREE, UNWIND, UNWIND, FREE, UNWIND, FRAME, UNWIND, ABORT],
    ERROR: [DISPLAY, 0x444d6d, FORMAT, FREE, IO, DROP, UNWIND, ABORT],
    RPC: [DISPLAY, 0x43b14b, RFORMAT, FREE, RIO, RDROP, UNWIND, ABORT],
    FRAME: [BODY, FREE, HEADER, FREE, UNWIND],
    FORMAT: [0x64df6e8, MSG, 0x2a02070], RFORMAT: [0x64df6e8, RMSG, 0x4ece1f0],
    DROP: [FREE, IO], RDROP: [FREE, RIO],
}
CALLS = {
    SCALAR: [0x2ce15ef, 0x2ce1662],
    POLL: [0x2acd482, 0x2ad14e2], 0x1456ae0: [0x2acd5d5, 0x2ad15d8],
    READ: [0x2b79eb1], DECODE: [0x2b79f70], ERROR: [0x2b79feb],
    0x5c842e0: [0x2700035, 0x2700264, 0x5860e34, 0x5860e79],
    0x2451fc0: [0x270006c], VALUE: [0x27000fc, 0x2700195, 0x27003df],
    0x5c84210: [0x27002a8, 0x5860ea3], 0x5c87d50: [0x270034b, 0x5860f09],
    0x5860e10: [0x59f8f34], 0x4e48760: [0x5860e5c],
    0x5a9efc0: [0x4e487a2], RPC: [0x59f8fea],
}
REFS = {
    0x64375a8: [0x270005b, 0x2700309], 0x64377f0: [0x2700562, 0x270057b],
    0x6444230: [0x2700532], 0x64c5bc0: [0x2700547],
    0x5ee2bb: [0x24520a3], 0x93bdd4: [0x5a9f0b3], 0x64f01c0: [0x270031b, 0x5860ed9],
    0x64f01d8: [0x270032c, 0x5860eea], 0x63fe250: [0x2700333, 0x5860ef1],
    0x63fe278: [0x270033a, 0x5860ef8],
    0x16087a0: [0x1609a80], 0x43b857: [0x1609a93],
}
SPANS = {
    0x2ce159d: '833e01751d488b5620b1024883faff746b488b7e084c8d42014c8946204839fa735a'
               '488b4e184885c9744f488b56100fb61a48ffc248ffc94889561048894e18b10880fb027335',
    0x2cd79c1: '833e017523488b46204883f8fb7711488b4e084883c004488946204839c87608c607024889f85bc3488b4618',
    0x2cd79f3: '488b4e100fb611',
    0x2cd7a3e: '4c01c14c29c048894e1048894618895704c60712',
    0x270031b: '488d059efede0348894424784c89742418488d3da5fede03488d0d16dfcf034c8d0537dfcf03488d542418be01000000ff159ff6dd03e966ffffff',
    0x5860ea8: '4084ed740a8b0525f3c80085c07522',
    0x5860ed9: '488d05e0f2c80048894424284c89742448488d3de7f2c800488d0d58d3b9004c8d0579d3b900488d542448be01000000ff15e1eac700eba6',
    0x2acd44e: '48c78348220000e80300004c89b390240000c683982400000166c783a12400000000488db328220000488dbc24d00200004c89e2e8a9c90a00440fb6bc24d00200004180ff02755d',
    0x2acd4f3: '440fb6a424d1020000440fb6b424d2020000488b8424d80200004889442418',
    0x2acd53c: '41f6c7010f846f020000',
    0x2acd5c6: '4c8b6424184c89e7',
    0x2acd7b5: '8b83fc2100008983002200004180e4014488a3062200004180e6014488b307220000',
    0x2ad14ac: '48c78348220000e80300004c89b390240000c683982400000166c783a12400000000488db328220000488dbc24a0020000488b542430e849890a00440fb6bc24a00200004180ff02750d',
    0x2ad1503: '440fb6b424a10200000fb6ac24a2020000488b8424a80200004889442418',
    0x2ad154b: '41f6c7010f845f010000',
    0x2ad15c9: '4c8b6c24184c89ef',
    0x2ad16b4: '8b83fc2100008983002200004180e6014488b3062200004080e5014088ab07220000',
    0x2700021: '4489c54989ce4989d44989f74889fbbf01000000',
    0x2700041: '85ed48898424a00000000f8480000000',
    0x27000d1: '4c897c24504c8964245848c7442440010000004c8974244848c744246000000000488d7c2418488d742440',
    0x2700112: '4180fd1275134c3b6424580f823f040000',
    0x27002ad: '4084ed740a8b0520ffde0385c0755f',
    0x24520aa: 'ba41000000',
    0x59f7feb: '49c785f81d0000005a620248b9000000000000184049898d001e0000',
    0x59f8024: 'b101f20f1005da0da6fa498985081e0000498b95f81d000049899590250000f2410f118598250000498985c8250000498db5d1250000488974244841c685d12500000041888dd2250000498db5101e00004889742458498985a0250000498995a825000041888dd0250000',
    0x59f8ef4: '498b85a0250000498b8da8250000450fb685d02500004c8b88a0000000488b80a800000048890424488dbc24600100004c89f6488b9424880000004c89742438',
    0x5860e1e: '4489c54989d4',
    0x5860e5a: '89ea',
    0x4e48774: '85d20f848b000000',
    0x5a9f0ba: 'ba41000000',
}


def observe(im):
    rel = im.relative()
    out = dict(calls=[], spans=[], references=[], literals={}, locations=[])
    for dest, sites in CALLS.items():
        for pc in sites:
            code = im.read(pc, 6)
            if code[0] == 0xe8:
                code = code[:5]
                operand = target = displacement(pc, code, 1)
            else:
                require(code[:2] == b'\xff\x15', f'call at {pc:#x}')
                operand = displacement(pc, code, 2)
                target = rel[operand]
            require(target == dest, f'call at {pc:#x} to {target:#x}')
            out['calls'].append(dict(site=pc, caller=im.fde(pc), instruction=code.hex(),
                                     operand=operand, destination=im.exact_fde(dest)))
    for pc, data in SPANS.items():
        require(im.read(pc, len(data)//2) == bytes.fromhex(data), f'span at {pc:#x}')
        out['spans'].append(dict(site=pc, caller=im.fde(pc), instructions=data))
    for dest, sites in REFS.items():
        for pc in sites:
            code = im.read(pc, 7)
            require(displacement(pc, code, len(code)-4) == dest, f'reference at {pc:#x}')
            out['references'].append(dict(site=pc, instruction=code.hex(), destination=dest))
    require(rel[0x64f01c0] == 0x1568de0, 'global initializer')
    out['initializer'] = im.exact_fde(rel[0x64f01c0])
    first, end = out['initializer']
    require(sha(im.read(first, end-first)) ==
            'c87c9590e5ab4cebd4a7110f74eda4a33237fac3843105dab89bc132924ac41c',
            'RE-005 argument cache initializer')
    for slot, suffix, line, column in [
            (LOCATION, 'tcp/read.rs', 19, 110), (0x64375a8, 'base/src/u.rs', 531, 9),
            (0x64377f0, 'bincode-fork/src/lib.rs', 171, 22),
            (0x6444230, 'runtime/context/runtime_mt.rs', 28, 9),
            (0x64c5bc0, 'runtime/context/runtime_mt.rs', 17, 17)]:
        path, l, c = im.location(slot, rel)
        require(path.endswith(suffix) and (l, c) == (line, column), 'source coordinate')
        out['locations'].append(dict(slot=slot, path_suffix=suffix, line=l, column=c))
    runtime = b'can call blocking only when running on the multi-threaded runtime'
    for addr, data in {**TEXT, 0x5ee2bb: runtime, 0x93bdd4: runtime, 0x43b857: b'\xc0\0'}.items():
        require(im.read(addr, len(data)) == data, f'literal at {addr:#x}')
        out['literals'][hex(addr)] = data.hex()
    return out


def select(u, fragment):
    n, = (n for n in u.all if n.startswith('_ZN') and 'typed' in n and fragment in n
          and 'drop_in' not in n and n.count('closure') == 1)
    return u.func(None, (n, '', 0, 0, 0))


def identity(fn):
    obj, name, sec, code = fn
    return stable(name), code, [(i, k, a, stable(t[0])) for i, k, a, t in obj.rela(sec)]


def bind(im, u, group, pc, body, relocation, dest):
    off, kind, add, sym = relocation
    obj = group[pc][0]
    require(add == -4 and displacement(pc, body, off) == dest, f'operand at {pc+off:#x}')
    record = dict(offset=off, symbol=stable(sym[0]), operand=dest)
    if dest in INDIRECT:
        fragment, addr = INDIRECT[dest]
        require(kind == 9 and fragment in sym[0] and im.relative()[dest] == addr, 'indirect edge')
        record['callee'] = im.exact_fde(addr)
    elif dest == UNWIND:
        stub = im.read(dest, 6)
        slot = displacement(dest, stub, 2)
        require(kind == 4 and stub[:2] == b'\xff\x25' and im.imports[slot] == sym[0]
                == '_Unwind_Resume', 'unwind import')
        record['import_slot'] = slot
    elif dest == SWITCH:
        require(kind == 2, 'state table')
        offsets = jump_offsets(obj, sym[1], sym[2], group[pc][2])
        require(offsets == [43, 474, 461, 117], 'poll dispatch')
        data = im.read(dest, 16)
        check_switch(data, dest, pc, offsets)
        record.update(offsets=offsets, table=data.hex())
    elif dest in TEXT:
        require(kind == 2, 'format string')
        owner, sec, pos = u.data(obj, sym)
        lit = TEXT[dest]
        require(owner.data[sec][pos:pos+len(lit)] == im.read(dest, len(lit)) == lit, 'format')
        record['literal'] = lit.hex()
    elif dest == LOCATION:
        require(kind == 2, 'source location')
        owner, sec, index = u.data(obj, sym)
        size, line, col = struct.unpack_from('<QII', owner.data[sec], index+8)
        (_, k, a, path), = (r for r in owner.rela(sec) if r[0] == index)
        owner, sec, pos = u.data(owner, path)
        file = owner.data[sec][pos+a:pos+a+size].decode()
        require(k == 1 and file.endswith('tcp/typed.rs'), 'poll coordinate')
        record['source_location'] = ['tcp/typed.rs', line, col]
    else:
        require(kind == 4, 'local call')
        child = u.func(obj, sym)
        require(identity(child) == identity(group[dest]), f'local callee at {pc+off:#x}')
        record.update(callee=im.exact_fde(dest), source_sha256=sha(child[3]))
    return record


def reader_layout(group):
    # Compare the accesses on the actual eight-CGU call chain. These are
    # independently located spans in unequal bodies. They earn no byte credit.
    checks = {
        DECODE: [
            (0xfa, 'c74424600100000066c744246400004c896424684c896c24704c897c2478'
                   '48c784248000000000000000488d7c2410488d742460'),
        ],
        VALUE: [
            (0xd, '833e01751a488b5620b102'),
            (0x22, '48897e20483b5608735a488b4e18'),
            (0x35, '488b5610'),
            (0x42, '4889561048894e18'),
        ],
        SCALAR: [(0x3, '833e01751c488b4e20'), (0x16, '48894e20483b4e08')],
    }
    rows = []
    for pc, spans in checks.items():
        code = group[pc][3]
        for off, data in spans:
            expected = bytes.fromhex(data)
            require(code[off:off+len(expected)] == expected, f'decoder layout for {pc:#x} at {off:#x}')
            rows.append(dict(target=pc, source_offset_in_function=off, source_bytes=data))
    return rows


def run(eight, single):
    im = image()
    a, b = (Units(directory, 'greetings') for directory in (eight, single))
    poll, short = (select(u, '12read_bincode') for u in (a, b))
    client, expanded = (select(u, '21read_bincode_response') for u in (a, b))
    decode = a.child(poll, 321, '6decode')
    require(identity(decode) == identity(a.child(client, 1681, '6decode')), 'decoder instance')
    for fn in [decode, b.child(short, 310, '6decode')]:
        cache = [(k, add) for _, k, add, sym in fn[0].rela(fn[2]) if 'build_mode9ARGUMENTS' in sym[0]]
        require(cache == [(2, 20), (2, -4), (2, 20)], 'cache state, cell and slow path')
    group = {
        POLL: poll, FRAME: a.child(poll, 602, 'FrameRead'),
        HEADER: a.child(poll, 208, 'read_header'), BODY: a.child(poll, 241, 'read_exact'),
        READ: a.child(poll, 130, 'read_bytes'), DECODE: decode,
        VALUE: a.child(decode, 303, 'TcpGreeting'), ERROR: a.child(poll, 444, '12read_bincode'),
        RPC: a.child(client, 1852, '21read_bincode_response'),
    }
    group[SCALAR] = a.child(group[VALUE], 93, 'read_u32')
    require(identity(a.child(group[VALUE], 169, 'read_u32')) == identity(group[SCALAR]), 'second tag')
    other = {POLL: short, DECODE: b.child(short, 310, '6decode'),
             ERROR: b.child(short, 433, '12read_bincode'),
             RPC: b.child(expanded, 5440, '21read_bincode_response')}
    for pc, fmt, io, drop, msg, constant in (
            (ERROR, FORMAT, IO, DROP, MSG, 0x2a02070), (RPC, RFORMAT, RIO, RDROP, RMSG, 0x4ece1f0)):
        fn = other[pc]
        other[fmt] = b.child(fn, 40, 'format_err')
        other[drop] = b.child(fn, 126, 'DecodeError')
        other[io] = b.child(fn, 104, 'io..error..Error')
        other[msg] = b.child(other[fmt], 34, '3msg')
        other[constant] = b.child(other[fmt], 54, '3msg')
        display = b.child(fn, 18, 'Display')
        require(identity(display) == identity(other.setdefault(0x1609a70, display)), 'Display instance')
    report = dict(target_sha256=SHA256, native=observe(im), records=[], support=[], unmatched=[])
    report['reader'] = reader_layout(group)
    raw, pos, tested, redirected = [], 0, 0, 0
    for pc, edges in LINKS.items():
        u, source, units = (a, group, 8) if pc in (POLL, FRAME) else (b, other, 1)
        fn = source[pc]
        entry = row(im, u, pc, fn, pos)
        entry['driver_cgus'] = units
        require(entry['comparison']['relocation_qualified'], f'comparison at {pc:#x}')
        entry['bindings'] = []
        code = bytes.fromhex(entry['target'])
        masked = set()
        for r, dest in zip(fn[0].rela(fn[2]), edges, strict=True):
            masked.update(range(r[0], r[0]+4))
            entry['bindings'].append(bind(im, u, source, pc, code, r, dest))
            bad = bytearray(code)
            bad[r[0]] ^= 1
            require(compare(fn[3], bad, entry['relocations'])['relocation_qualified'], 'field mask')
            try:
                bind(im, u, source, pc, bad, r, dest)
            except ValueError:
                redirected += 1
            else:
                raise ValueError('redirected operand accepted')
        for off in set(range(len(code))) - masked:
            bad = bytearray(code)
            bad[off] ^= 1
            require(not compare(fn[3], bad, entry['relocations'])['relocation_qualified'], 'opcode mutation')
            tested += 1
        report['records'].append(entry)
        raw.append(fn[3].hex()+'\n')
        pos += len(fn[3])
    report['controls'] = dict(unmasked=tested, redirected=redirected)
    report['summary'] = summarize([item['comparison'] for item in report['records']])
    # Each object configuration stands alone. Keep the alternate code generation,
    # including the non-matching error closure actually called by the matching poll.
    for u, source, units, support, negative in [
            (a, group, 8, (HEADER, BODY), (DECODE, VALUE, READ, ERROR, RPC, SCALAR)),
            (b, other, 1, (0x1609a70, 0x2a02070, 0x4ece1f0), (POLL, DECODE, IO, RIO, MSG, RMSG))]:
        for pc in support + negative:
            fn = source[pc]
            info = row(im, u, pc, fn, pos)
            info['driver_cgus'] = units
            if pc in support:
                require(info['comparison']['relocation_qualified'], f'support at {pc:#x}')
                report['support'].append(info)
            else:
                require(info['comparison'] is None, f'recheck negative {pc:#x}')
                report['unmatched'].append(info)
            raw.append(fn[3].hex()+'\n')
            pos += len(fn[3])
    return report, ''.join(raw)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('eight', type=Path)
    parser.add_argument('single', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = run(args.eight, args.single)
    for file, data in [('records.json', json.dumps(report, indent=2)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE / file).write_text(data, encoding="utf-8")
        else:
            require((HERE / file).read_text(encoding="utf-8") == data, file+' differs')
    print(SHA256, report['summary'], report['controls'])
    print({k: len(v) for k, v in report['native'].items()})
    for key in ('records', 'support', 'unmatched'):
        for r in report[key]:
            print(key, hex(r['start']), r['end']-r['start'], r['source_size'],
                  r['comparison']['raw_equal_bytes'] if r['comparison'] else 'extent mismatch')
