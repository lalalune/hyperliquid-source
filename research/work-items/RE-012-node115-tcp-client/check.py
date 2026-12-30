"""Recover #115 client transitions and compare full object functions to FDEs."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-listener-retry'))
from replay import read
from verify import (CONSTANTS, LOCATIONS, SHA256, Object, bind, compare, cstring,
                    displacement, load_image, require, select, sha, stable)

DIAL = 0x5ab3b90
CONNECT = 0x5ab2680
WRITE = 0x5ab2e60
STREAM_DROP = 0x5a50650
SEND = 0x5a7f6f0
CONSTANTS.update({0x457be0: 32, 0x93c522: 31, 0x93c599: 9, 0x94d332: 20})
LOCATIONS.update({0x64bab40, 0x64bb0b0, 0x64b94b0, 0x64b9498, 0x64b9480, 0x64c5858, 0x649e900})

TABLES = {
    0x5a7f70d: (0x939a0c, [0x5a7f71d, 0x5a7f812, 0x5a7f805, 0x5a7f7ce, 0x5a7fc0b, 0x5a7fe0b]),
    0x5a7f7dc: (0x939a24, [0x5a7f7ec, 0x5a7f82e, 0x5a7f81f, 0x5a7f7fc]),
    0x5ab269e: (0x939f44, [0x5ab26ae, 0x5ab2ccc, 0x5ab2cbf, 0x5ab27a9]),
    0x5ab27bb: (0x939f54, [0x5ab27d5, 0x5ab2ce8, 0x5ab2cd9, 0x5ab2c7c]),
    0x5ab2c8a: (0x939f64, [0x5ab2c9a, 0x5ab2d06, 0x5ab2cf7, 0x5ab2a27]),
    0x5ab2e8f: (0x939f74, [0x5ab2e9f, 0x5ab37d5, 0x5ab37c8, 0x5ab2fb0]),
    0x5ab2fcc: (0x939f84, [0x5ab2fdc, 0x5ab37f4, 0x5ab37e2, 0x5ab30f6]),
    0x5ab310d: (0x939f94, [0x5ab311d, 0x5ab3833, 0x5ab3824, 0x5ab34ed]),
    0x5ab33da: (0x939fb4, [0x5ab33ea, 0x5ab3806, 0x5ab3815, 0x5ab3439, 0x5ab3583]),
    0x5ab344c: (0x939fc8, [0x5ab345c, 0x5ab3851, 0x5ab3842, 0x5ab349a]),
    0x5ab350c: (0x939fa4, [0x5ab351c, 0x5ab3874, 0x5ab3860, 0x5ab37a0]),
    0x5ab3bb5: (0x939fe8, [0x5ab3bc5, 0x5ab3d6f, 0x5ab3d62, 0x5ab3bf6]),
    0x5ab3c07: (0x939ff8, [0x5ab3c17, 0x5ab3d7c, 0x5ab3d8e, 0x5ab3c2e]),
    0x5ab3cf8: (0x93a00c, [0x5ab3ecd, 0x5ab3db2, 0x5ab3da0, 0x5ab3d08]),
    0x5ab3d1d: (0x93a01c, [0x5ab3d2d, 0x5ab3dd3, 0x5ab3dc4, 0x5ab3d38]),
}

CALLS = {
    DIAL: [0x5a664eb, 0x5a6b1cf, 0x5ab2a85],
    CONNECT: [0x59f7c3b, 0x5a7fc1a],
    WRITE: [0x59f7ea5, 0x5a7fe1a],
    0x5ab4390: [0x59f8520], 0x5ab5be0: [0x5ab34a9, 0x5ab6d5e],
    0x5ab6ce0: [0x5ab358f], 0x5ab25f0: [0x59f8fea],
    0x5861230: [0x59f7e11], 0x5860e10: [0x59f8f34],
    0x5a5b2e0: [0x5a7fc2d], STREAM_DROP: [0x5ab2c1d, 0x5ab2d89],
    0x5b26b00: [0x5ab3653, 0x59f875d],
    0x5a52520: [0x5a50676, 0x5a5067f], 0x5a4fb70: [0x5a50688],
    0x5a41f10: [0x5ab3e31, 0x5ab4115], 0x5a5be00: [0x5ab3e03, 0x5ab40b9, 0x5a41f32],
    0x5a4fb20: [0x5ab42c0, 0x5ab433d], 0x5a4b8f0: [0x5ab3e24, 0x5ab3e7b, 0x5ab40f1],
    0x4ece740: [0x5ab4123], 0x4ece1f0: [0x5ab415f], 0x4ece230: [0x5ab2fa3],
    0x4ece530: [0x4ece214], 0x4ece2a0: [0x4ece271],
    0x4ee5320: [0x5ab407d, 0x5ab416c], 0x5a518e0: [0x5ab4096, 0x5ab4185],
    0x5cf24b0: [0x5ab3f74], 0x475b2e0: [0x5ab3f17], 0x5cf22f0: [0x5ab3fd5],
    0x4784d00: [0x5ab41c4], 0x15ed960: [0x5ab28b5, 0x5ab31e9, 0x59f831a],
    0x5c842e0: [0x5a7fbd6, 0x5a7fc56, 0x5a7fcdd, 0x5a7fe87],
    'getsockopt': [0x5ab4026], '__errno_location': [0x5ab406a],
    'close': [0x5ab3f8d, 0x5ab408d, 0x5ab417a, 0x5a50664],
}

# Bytes through the branch opcode, displacement width, destination.
BRANCHES = {
    0x5ab411a: ('4983fc0275', 1, 0x5ab4136),
    0x5ab414d: ('807b200074', 1, 0x5ab4192),
    0x5ab2a92: ('4983fe0375', 1, 0x5ab2ad7),
    0x5ab2bf9: ('4183fe0273', 1, 0x5ab2c49),
    0x5ab2c18: ('833f0274', 1, 0x5ab2c26),
    0x5ab2eee: ('8338020f85', 4, 0x5ab3007),
    0x5ab3406: ('803e000f84', 4, 0x5ab354b),
    0x5ab3625: ('41f6c7010f84', 4, 0x5ab3772),
    0x5ab378f: ('4d85f60f85', 4, 0x5ab364c),
    0x5ab6a6c: ('807b300075', 1, 0x5ab6a7a),
    0x59f874e: ('4839c375', 1, 0x59f8769),
    0x5a7fae4: ('76', 1, 0x5a7fb18),
    0x5a7fbbe: ('0f85', 4, 0x5a7fccb),
    0x5a7fc8c: ('80bb580100000074', 1, 0x5a7fcaf),
    0x5a7fd92: ('660f2ec80f82', 4, 0x5a7fea1),
    0x5a7fdd0: ('84c90f85', 4, 0x5a7fea1),
}


def reject(check, data, index):
    bad = bytearray(data)
    bad[index] ^= 1
    try:
        check(bad)
    except ValueError:
        return
    raise ValueError('accepted mutation')


def inspect(im):
    out = dict(target_sha256=SHA256, calls=[], tables=[], branches=[], locations=[],
               data=[], sites=[], records=[])
    rel = im.relative()
    for target, sites in CALLS.items():
        for pc in sites:
            op = b'\xe8' if read(im, pc, 1) == b'\xe8' else b'\xff\x15'
            raw = read(im, pc, len(op)+4)

            def check(code):
                require(code.startswith(op), 'call opcode')
                d = displacement(pc, code, len(op))
                dest = d if len(op) == 1 else rel.get(d, im.imports.get(d))
                require(target == dest, f'callee {pc:#x}')
                return d

            operand = check(raw)
            reject(check, raw, len(op))
            out['calls'].append(dict(pc=pc, fde=im.fde(pc), operand=operand, data=raw.hex(),
                                     callee=target if isinstance(target, str) else im.exact_fde(target)))
    for pc, (addr, expected) in TABLES.items():
        code = read(im, pc, 7)
        require(code.startswith(b'\x48\x8d\x0d') and displacement(pc, code, 3) == addr, 'switch')
        data = read(im, addr, 4*len(expected))

        def check_table(raw):
            actual = [addr+d for d, in struct.iter_unpack('<i', raw)]
            require(actual == expected and all(im.fde(d) == im.fde(pc) for d in actual), 'table')

        check_table(data)
        for at in range(0, len(data), 4):
            reject(check_table, data, at)
        out['tables'].append(dict(pc=pc, start=addr, data=data.hex(), destinations=expected))
    for pc, (prefix, n, dest) in BRANCHES.items():
        op = bytes.fromhex(prefix)
        raw = read(im, pc, len(op)+n)

        def check_branch(code):
            require(code.startswith(op), 'branch predicate')
            require(pc+len(code)+int.from_bytes(code[-n:], 'little', signed=True) == dest,
                    f'edge {pc:#x}')

        check_branch(raw)
        reject(check_branch, raw, len(op)-1)
        reject(check_branch, raw, len(op))
        out['branches'].append(dict(pc=pc, data=raw.hex(), taken=dest, fallthrough=pc+len(raw)))
    for pc, filename, line, col in [
        (0x5ab2cbf, 'tcp_client.rs', 25, 70), (0x5ab37c8, 'tcp_client.rs', 45, 84),
        (0x5ab37e2, 'tcp_client.rs', 50, 115), (0x5ab3806, 'tcp_client.rs', 55, 13),
        (0x5ab3d62, 'tcp_stream.rs', 33, 60),
    ]:
        addr = displacement(pc, read(im, pc, 7), 3)
        path = 'net_utils/src/tcp/' + filename
        require(im.location(addr, rel) == (path, line, col), 'source coordinate')
        out['locations'].append(dict(pc=pc, addr=addr, filename=path, line=line, column=col))
    for sites, addr, text in [
        ([0x5ab2700], 0x431e1d, b'\x12TcpClient connect \xc0\0'),
        ([0x5ab3059], 0x441667, b'\x10TcpClient write \xc0\0'),
        ([0x59f81a9], 0x443411, b'\x0fTcpClient read \xc0\0'),
        ([0x5ab2b42, 0x5ab36b5, 0x59f8628], 0x4326d0, b'\x0clu::timeout \xc0\x02: \xc0\0'),
        ([0x5ab2ef7], 0x93c582, b'TcpClient not connected'),
        ([0x5ab2f5e], 0x4492a0, b'\xc0\x10 @@ [self.desc: \xc0\x01]\0'),
        ([0x5ab4153], 0x93c599, b'ip not v4'),
        ([0x5ce9843], 0x94d332, b'deadline has elapsed'),
        ([0x59f7c9c, 0x5a7fbaf], 0x458eb0, struct.pack('<d', 2.0)),
        ([0x5a7fadc, 0x5a7fd8a], 0x4593d0, struct.pack('<d', 5.0)),
        ([0x5ab6a72], 0x459b70, struct.pack('<d', 20.0)),
    ]:
        for pc in sites:
            n = 4 if addr in (0x458eb0, 0x4593d0, 0x459b70) else 3
            require(displacement(pc, read(im, pc, n+4), n) == addr, f'data xref {pc:#x}')
        require(read(im, addr, len(text)) == text, f'data {addr:#x}')
        out['data'].append(dict(sites=sites, addr=addr, data=text.hex()))
    # Description adapter -> quoted &String -> str::Debug. Its writer
    # dispatches through the first method of a four-word trait object.
    for pc, dest in [(0x5ab2f4f, 0x5829ea0), (0x5829eb7, 0x4f0d8d0),
                     (0x5829ec3, 0x64b0ec0), (0x5829f04, 0x9365e2)]:
        require(displacement(pc, read(im, pc, 7), 3) == dest, 'description binding')
    require(rel[0x64b0ec0+24] == 0x14cd3b0, 'limiting writer')
    require(rel[displacement(0x4f0d8de, read(im, 0x4f0d8de, 6), 2)] == 0x1689750, 'quoted str')
    require(read(im, 0x1689779, 5) == bytes.fromhex('be22000000'), 'opening quote')
    require(read(im, 0x5829ea9+5, 4) == struct.pack('<I', 10_000), 'description limit')
    require(read(im, 0x9365e2, 5) == b'[...]', 'limit suffix')
    for pc in (0x5ab2b33, 0x5ab36a6, 0x59f8619):
        require(rel[displacement(pc, read(im, pc, 7), 3)] == 0x5ce9840, 'elapsed formatter')
    for pc, value in [(0x59f7c13, 2.), (0x59f7ff6, 6.), (0x5a7fbf3, 2.), (0x5a7fdf3, 20.),
                      (0x5ab3556, 60.)]:
        require(read(im, pc+2, 8) == struct.pack('<d', value), 'timeout immediate')
    for pc, data in [(0x59f7feb, '49c785f81d0000005a6202'), (0x59f8172, 'c684242806000000'),
                     (0x5ab3658, '49c70702000000'), (0x59f8762, '49c70602000000'),
                     (0x5ab354b, '48c783a807000000000000'), (0x5a7fbb7, '0f92c008c884c0'),
                     (0x5a7fea1, '488b836001000048ffc048c7c1ffffffff480f45c848898b60010000')]:
        require(read(im, pc, len(data)//2).hex() == data, f'field {pc:#x}')
    for a, b in [(0x59f7c13, 0x59f7ca4), (0x59f7feb, 0x59f8000), (0x59f8172, 0x59f81b0),
                 (0x59f86f4, 0x59f8769), (0x59f8ed9, 0x59f9044), (0x5ab6a6c, 0x5ab6a81),
                 (0x5a7fadc, 0x5a7fb28), (0x5a7fbaf, 0x5a7fce2), (0x5a7fd78, 0x5a7febd),
                 (0x5829ea0, 0x5829ef0)]:
        out['sites'].append(dict(start=a, end=b, fde=im.fde(a), data=read(im, a, b-a).hex()))
    return out


def image():
    im = load_image()
    im.read = lambda a, n: read(im, a, n)
    symbols = im.named['.dynsym']['offset']
    strings = im.named['.dynstr']['offset']
    im.imports = {p: cstring(im.blob, strings + struct.unpack_from('<I', im.blob, symbols + i*24)[0])
                  for p, k, _, i in im.relocations() if k == 6}
    return im


def child(item, objects, fragment):
    # ThinLTO emits private copies. Section references can only designate
    # definitions inside the referring object. Resolve externs by full name.
    obj, _, sec, _ = item
    refs = {(name, local) for _, k, a, (name, local, *_) in obj.rela(sec)
            if fragment in name and k in (4, 9) and a == -4}
    require(len(refs) == 1, f'ambiguous child {fragment}')
    name, local = refs.pop()
    if local:
        found = select([obj], fragment, 0)
        require(found[2] == local, 'local definition')
        return found
    return select(objects, name, 0)


def bodies(directory):
    release = directory / 'release'
    deps = release / 'deps'
    root, = (p.name for p in deps.glob('tcp_client-????????????????')
             if p.samefile(release / 'tcp-client'))

    def group(crate):
        prefix = root + '.' + crate + ('.' if crate == 'tcp_client' else '-')
        return [Object(p) for p in sorted(deps.glob(prefix + '*.o'))]

    app, net, tokio = group('tcp_client'), group('net_utils'), group('tokio')
    dial = select(app, 'Stream$GT$7connect28', 0)
    stream_drop = select(app, 'drop_in_place$LT$net_utils..tcp..asynchronous..Stream$GT$', 0)
    disconnected = select(net, '6client12disconnected', 0)
    results = {
        DIAL: dial,
        STREAM_DROP: stream_drop,
        0x5a52520: child(stream_drop, app, 'asynchronous..Traffic$GT$'),
        0x5a4fb70: child(stream_drop, app, 'asynchronous..Compression$GT$'),
        0x5a41f10: child(dial, app, 'TcpStream..connect$LT$core..net..socket_addr..SocketAddr'),
        0x5a5be00: child(dial, app, 'TcpStream..connect_mio'),
        0x5a4fb20: child(dial, app, 'drop_in_place$LT$tokio..net..tcp..stream..TcpStream$GT$'),
        0x4ece1f0: child(dial, app, '6anyhow5error31'),
        0x4ece230: child(disconnected, net, '6anyhow5error31'),
        0x5ce9840: select(tokio, 'Elapsed$u20$as$u20$core..fmt..Display', 0),
        0x4784d00: child(dial, net, '11from_socket'),
        0x475b2e0: child(dial, group('mio'), '9TcpStream7connect'),
        0x4ece740: child(dial, app, '6anyhow5error72'),
        0x5cf24b0: child(dial, tokio, 'new_with_interest_and_handle'),
        0x5cf22f0: child(dial, tokio, 'Registration10poll_ready'),
        0x5a4b8f0: child(dial, app, 'drop_in_place$LT$std..io..error..Error'),
        0x5a518e0: child(dial, app, 'registration..Registration$GT$'),
        0x4ee5320: child(dial, app, 'poll_evented..PollEvented$LT$E$GT$$u20$as'),
        CONNECT: select(app, '6Client7connect28', 0),
        WRITE: select(app, '6Client5write28', 0),
        0x5a5b2e0: select(app, 'client..Client..connect..', 0),
        0x5b26b00: select(app, 'option..Option$LT$net_utils..tcp..asynchronous..Stream$GT$', 0),
        SEND: select(app, '8Outbound4send28', 0),
    }
    return results, app + net + tokio


def compare_all(directory):
    im = image()
    out = inspect(im)
    items, group = bodies(directory)
    positive = {DIAL, STREAM_DROP, 0x5a52520, 0x5a4fb70, 0x5a41f10, 0x5a5be00, 0x5a4fb20,
                0x4ece1f0, 0x4ece230, 0x5ce9840, 0x4784d00, 0x475b2e0, 0x4ece740}
    chunks, offset = [], 0
    for pc, (obj, name, sec, code) in items.items():
        _, end = im.exact_fde(pc)
        target = read(im, pc, end-pc)
        rel = list(obj.rela(sec))
        rows = [dict(offset=o, kind=k, addend=a) for o, k, a, _ in rel]
        comparison = compare(code, target, rows) if len(code) == len(target) else None
        record = dict(start=pc, end=end, target_body_sha256=sha(target), target=target.hex(),
                      source_offset=offset, source_size=len(code), source_body_sha256=sha(code),
                      symbol=stable(name), relocations=rows, comparison=comparison)
        if pc == SEND:
            record['scope'] = 'per-item send only vs complete dequeue worker'
        matched = bool(comparison and comparison['relocation_qualified'])
        require(matched == (pc in positive), f'comparison changed at {pc:#x}')
        if matched:
            bindings = [bind(im, pc, target, obj, sec, r, group) for r in rel]
            for r, item in zip(rel, bindings):
                off = r[0]
                expected = item['operand']
                dest = item.get('target')
                if dest in items:
                    require(item['object_symbol'] == stable(items[dest][1]), f'child {dest:#x}')
                if pc == DIAL and 'offsets' in item:
                    table, edges = TABLES[pc+off-3]
                    require(table == expected and edges == [pc+d for d in item['offsets']], 'switch')
                # A changed rel32 is invisible to comparison alone.
                def check_operand(data):
                    require(displacement(pc, data, off) == expected, 'wrong operand')
                check_operand(target)
                reject(check_operand, target, off)
            reject(lambda b: require(compare(code, b, rows)['relocation_qualified'], 'opcode'), target, 0)
            record['bindings'] = bindings
        chunks.append(code.hex()+'\n')
        offset += len(code)
        out['records'].append(record)
    return out, ''.join(chunks)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = compare_all(args.directory)
    for filename, data in [('records.json', json.dumps(report, indent=2)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE / filename).write_text(data, encoding="utf-8")
        else:
            require((HERE / filename).read_text(encoding="utf-8") == data, filename+' differs')
    matched = [r for r in report['records'] if 'bindings' in r]
    print(SHA256)
    print('Mutations rejected:', len(report['calls']), 'calls,',
          sum(len(t['destinations']) for t in report['tables']), 'table entries,',
          2*len(report['branches']), 'branch fields,', len(matched), 'opcodes,',
          sum(len(r['bindings']) for r in matched), 'relocations')
    print('address target_size source_size raw_equal unmasked_differences')
    for row in report['records']:
        comp = row['comparison']
        result = [comp['raw_equal_bytes'], len(comp['non_relocation_difference_offsets'])] if comp else ['extent mismatch']
        print(hex(row['start']), row['end']-row['start'], row['source_size'], *result)
