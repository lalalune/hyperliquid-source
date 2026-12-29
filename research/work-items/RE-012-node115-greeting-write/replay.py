"""RE-012. Offline #115 ABCI greeting sends, two-pass encoding and cancellation."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
from replay import SHA256, Units, compare, displacement, image, require, row, sha, stable, summarize
from verify import check_switch, jump_offsets

POLL, SEND, FRAME, CHUNK, TIMER = 0x2b7a140, 0x2b7a290, 0x2ac5520, 0x2aaa460, 0x2abc7e0
ENCODE, TWO_PASS, SIZE, WRITE = 0x2700cc0, 0x232b860, 0x2cd6aa0, 0x2cd6de0
REJECT, INLINE, ISIZE, IWRITE = 0x58619b0, 0x58238a0, 0x58200f0, 0x5820410
FREE, UNWIND, ABORT = 0x64df4a0, 0x63f0a50, 0x64df4c0
SWITCH, LOCATION = 0x604cac, 0x644b008
ALLOC, CAPACITY = 0x64df480, 0x64df498
INDIRECT = {
    ALLOC: ('_rjem_malloc', 0x6355830), CAPACITY: ('12handle_error', 0x141e264),
    FREE: ('_rjem_sdallocx', 0x635de30), ABORT: ('panic_in_cleanup', 0x1680cab),
    0x64e1360: ('34panic_const_async_fn_resumed_panic', 0x1681e80),
    0x64e1368: ('28panic_const_async_fn_resumed', 0x1681e60),
    0x64dfdc8: ('9drop_slow', 0x5ce8da0), 0x64dfdb8: ('9drop_slow', 0x5ce86d0),
}
LINKS = {
    POLL: [SWITCH, ENCODE, SEND, FRAME, FREE, LOCATION, 0x64e1360, LOCATION, 0x64e1368,
           UNWIND, FRAME, FREE, UNWIND, ABORT],
    FRAME: [CHUNK, FREE, FREE, UNWIND, FREE, FREE, UNWIND],
    TWO_PASS: [SIZE, ALLOC, CAPACITY, WRITE, FREE, CAPACITY, FREE, UNWIND],
    INLINE: [ISIZE, ALLOC, CAPACITY, IWRITE, FREE, CAPACITY, FREE, UNWIND],
    CHUNK: [0x64dfdc8, 0x64dfdb8, TIMER, TIMER, ABORT, UNWIND],
}
CALLS = {
    POLL: [0x2acecde, 0x2ad2cb4], FRAME: [0x2aced09, 0x2ad2cdf, 0x2b7a1e5, 0x2b7a25f],
    CHUNK: [0x2ac5537], TIMER: [0x2aaa4b0, 0x2aaa4ce],
    ENCODE: [0x2b7a182], SEND: [0x2b7a1b7], 0x5cdfc90: [0x2b7afda],
    TWO_PASS: [0x2700d70, 0x2700f18], SIZE: [0x232b89d], WRITE: [0x232b91a],
    0x24531c0: [0x2700d05], REJECT: [0x5a646b2], 0x4e49fc0: [0x58619e0],
    0x5a9cf60: [0x4e49ff1], INLINE: [0x4e4a053, 0x4e4a0f5],
    ISIZE: [0x58238d6], IWRITE: [0x5823953], 0x5ab6ce0: [0x5a646f9],
    0x5a59590: [0x5a64733], 0x5c842e0: [0x2700cdb, 0x2700d7d, 0x58619cb, 0x58619ed],
    0x5c84210: [0x2700da7, 0x5861a17], 0x5c87d50: [0x2700ead, 0x5861ae1],
    0x6355830: [0x232b8bc, 0x58238f5, 0x2b7a709],
    0x635de30: [0x232b965, 0x582399e, 0x2b7a205, 0x2b7a273, 0x2700e22, 0x5861a91],
}
REFS = {
    0x60570b: [0x2acec96, 0x2ad2c6c], 0x93acba: [0x5a64619], 0x606f16: [0x2b7b2ab],
    0x64375a8: [0x2700cf4], 0x649db00: [0x4e49fe0], 0x5ee2bb: [0x24532a3],
    0x64f01c0: [0x2700e7d, 0x5861ab1], 0x64f01d8: [0x2700e8e, 0x5861ac2],
    0x63fe250: [0x2700e95, 0x5861ac9], 0x63fe278: [0x2700e9c, 0x5861ad0],
    0x5f3b68: [0x2700dfe], 0x935dc0: [0x5861a6d],
}
TEXT = {
    0x60570b: b'send abci greeting', 0x93acba: b'connection_limit_checks error',
    0x606f16: b'tcp_chunk', 0x459b70: struct.pack('<d', 20.0),
    0x5ee2bb: b'can call blocking only when running on the multi-threaded runtime',
}
SPANS = {
    0x2cd6add: '488b42104883f8ff0f84cc02000048ffc04889421048c70708000000',
    0x2cd6e25: '4c8d7a10488b7220483972100f8416040000488b4218c604300048ffc64989d648897220',
    0x5820455: '4c8d7a10488b7220483972100f8403040000488b4218c604300048ffc64989d648897220',
    0x2acec7b: '488d8b10120000488983381200008993401200000fb68378120000488d156e6ab3fd4889938012000048c7838812000012000000488d9318110000488993c015000048898bc8150000c683d0150000008883d11500004c8db3801200004c89f74c89e6e85db40a00b103a8010f852f1700004889d580bbd015000003753080bbb815000003750c488dbbd0120000e81268ffff488bb3901200004885f6740f488bbb9812000031d2ff157707a103',
    0x2ad2c51: '488d8b10120000488983381200008993401200000fb68378120000488d15982ab3fd4889938012000048c7838812000012000000488d9318110000488993c015000048898bc8150000c683d0150000008883d11500004c8db3801200004c89f74c89e6e887740a00b103a8010f85811700004889d580bbd015000003753080bbb815000003750c488dbbd0120000e83c28ffff488bb3901200004885f6740f488bbb9812000031d2ff15a1c7a003',
    0x5a64608: '4989f7488db3980000004c8db340010000488d0d9a66edfa48898b4001000048c783480100001d00000048899b800400004889b3880400004c8dab9004000066c78390040000000041b81d00000031c04989dceb4b',
    0x5a64682: '4989f74c8ba380040000488bb3880400000fb68391040000488b8b400100004c8b8348010000488dbb500100000fb6d0e8f9d2dfff0f10835801000048c783680100000000000048b80000000000004e40488983700100004c89a3780100000f118380010000c68378040000004c89fe488dbb68010000e8e22505004989c44989d74883f801751941c6450003',
    0x5ab354b: '48c783a80700000000000048be0000000000004e404889b3b0070000488993b807000048898bc0070000488983c8070000c683b80a000000',
    0x2700cce: '89d54989f54889fbbf01000000e8003658034989c64189d785ed747c',
    0x2700d66: '488d7c24104c89ee31d2e8ebaac2ff',
    0x2700dac: '4084ed740e8b0521f4de0385c00f85be000000488b4c24104883f9087513488b442428488943100f104424180f1103eb55488b442418488b7c242048c7030000000048c743080100000048c7431000000000488d15632deffd48630c8a4801d1ffe1',
    0x2700e0e: '4885c0741f4889c6eb08be100000004889c731d2ff1578e6dd03eb084531e4e8eed6faff4889d8',
    0x2700e7d: '488d053cf3de0348894424584c89742430488d3d43f3de03488d0db4d3cf034c8d05d5d3cf03488d542430be01000000ff153debdd03e907ffffff',
    0x2700f0e: '488d7c24104c89ee31d2e843a9c2ff',
    0x232b876: '48c744244000000000488954243048894c24384c8b3e4983c710488d7c2408488d5424304c89fee8feb19a00837c240808752c4c8b6c24404d85ed0f88c50000007432',
    0x232b8d5: '0f104424080f104c24180f114b100f1103e980000000b8010000004c896c2418488944242048c7442428000000004c896424084c89742410488d7c2430488d5424084c89fee8c1b49a00837c243008751d488d442418488b481048894b180f10000f11430848c70308000000eb280f104424300f104c24400f114b100f1103488b7424184885f6740d488b7c242031d2ff15353b1b04',
    0x58619bc: '89d54889fb4889742420bf01000000e8102942004989c64189d74889e7488d74242089eae8db855eff',
    0x5861a1c: '4084ed740e8b05b1e7c80085c00f8582000000488b0c244883f9087513488b442418488943100f104424080f1103eb55488b442408488b7c241048c7030000000048c743080100000048c7431000000000488d154c430dfb48630c8a4801d1ffe14885c0741f4889c6eb08be100000004889c731d2ff1509dac700eb084531e4e8cffef7ff4889d8',
    0x4e49fcf: '4c8b3e85d27475',
    0x58238b9: '48c744244000000000488954243048894c2438488d7c2408488d542430e815c8ffff837c240808752c4c8b6c24404d85ed0f88c500000074324c89efff1585bbcb004885c07529bf010000004c89eeff158abbcb000f104424080f104c24180f114b100f1103e980000000b8010000004c896c2418488944242048c7442428000000004c896424084c897c2410488d7c2430488d5424084c89f6e8b8caffff837c243008751d488d442418488b481048894b180f10000f11430848c70308000000eb280f104424300f104c24400f114b100f1103488b7424184885f6740d488b7c242031d2ff15fcbacb00',
    0x2b7a2ca: '488b43104c8b63184c8b6b20488b0bf20f1043084981fd010400000f93c2be60f0ffff03b0900000006683fefe400f92c64020d6488d5328488994248000000048894b28f20f114330488943384c8963404c896b484088b308030000488d93090300004889542470c68309030000004889435048894b58f20f1143604084f60f8463010000',
    0x2b7a4b2: '48b800000000000000804531ffe9e5010000',
    0x2b7a6a9: '488943684c8963704c896b784c89e848c1e8207444',
    0x2b7a702: '4d8d75054c89f7ff15714d96034885c00f842d0200004c8da3800000004c89b38000000048898388000000410fcd44892848c78390000000040000004883bb800000000475094c89e7ff15374f9603488b83880000004488780448c78390000000050000004c8b6b704c8b7378488b83800000004883c0fb4939c60f875a01000041bc050000004d85f67416488bbb880000004c01e74c89ee4c89f2ff15644d9603488d8b980000004d01f44c89a390000000488b8388000000488983980000004c89a3a000000048c783a800000000093d00743d',
    0x2b7a816: '488983b0000000660f1001660f1183b8000000488b4110488983c800000048c783d000000000000000e9d9090000',
    0x2b7b21d: '488b93c00000004885d20f8426010000488b8bb8000000488b83c80000004839d0480f43c2488d34014829c24889b3b8000000488993c0000000',
    0x2b7b281: '488b7b50488db3b0000000f20f104360807b58007508f20f1005d1e88dfd4c8d83e00000004c894424684c8d3d64bca8fd4c89bbe000000048c783e8000000090000004889bbf000000048898bf800000048898300010000488993080100004889b310010000c6835801000000f20f11442460f20f118360010000488d83000300004889442450c683000300000041bc09000000',
    0x2b7af1c: '488b83e0010000488b8be8010000',
    0x2ac5524: '80bfe10200000375454889fb4881c7b8000000e8244ffeff',
    0x2aaa464: '80bf2002000003754f4889fb80bf1a020000037543488dbb9000000080bb88000000007411',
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
            (LOCATION, 'tcp/write.rs', 11, 17), (0x644b050, 'tcp/write.rs', 15, 120),
            (0x64375a8, 'base/src/u.rs', 531, 9), (0x649db00, 'base/src/u.rs', 531, 9)]:
        path, l, c = im.location(slot, rel)
        require(path.endswith(suffix) and (l, c) == (line, column), 'source coordinate')
        out['locations'].append(dict(slot=slot, path_suffix=suffix, line=l, column=c))
    load = im.read(0x2b7b297, 8)
    require(load[:4] == bytes.fromhex('f20f1005') and displacement(0x2b7b297, load, 4)
            == 0x459b70, 'zero tag selects twenty seconds')
    for addr, data in TEXT.items():
        require(im.read(addr, len(data)) == data, f'constant at {addr:#x}')
        out['literals'][hex(addr)] = data.hex()
    out['error_tables'] = []
    for pc, addr, done in ((ENCODE, 0x5f3b68, 0x2700e32), (REJECT, 0x935dc0, 0x5861aa1)):
        code = im.read(addr, 32)
        targets = [addr+x for x in struct.unpack('<8i', code)]
        require(targets == [done, done, done, done-36, done, done-8, done, done-26],
                'EncodeError cleanup dispatch')
        require(all(im.fde(t)[0] == pc for t in targets), 'local error cleanup')
        out['error_tables'].append(dict(address=addr, data=code.hex(), targets=targets))
    return out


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
        require(offsets == [31, 235, 222, 115], 'poll dispatch')
        data = im.read(dest, 16)
        check_switch(data, dest, pc, offsets)
        record.update(offsets=offsets, table=data.hex())
    elif dest == LOCATION:
        require(kind == 2, 'source location')
        owner, sec, index = u.data(obj, sym)
        size, line, col = struct.unpack_from('<QII', owner.data[sec], index+8)
        (_, k, a, path), = (r for r in owner.rela(sec) if r[0] == index)
        owner, sec, pos = u.data(owner, path)
        file = owner.data[sec][pos+a:pos+a+size].decode()
        require(k == 1 and file.endswith('tcp/write.rs'), 'poll coordinate')
        record['source_location'] = ['tcp/write.rs', line, col]
    else:
        require(kind == 4, 'local call')
        child = u.func(obj, sym)
        require(identity(child) == identity(group[dest]), f'local callee at {pc+off:#x}')
        record.update(callee=im.exact_fde(dest), source_sha256=sha(child[3]))
    return record


def run(directory):
    im = image()
    u = Units(directory, 'greeting-write')
    # The two write polls have the same machine code. Follow their respective
    # serializer calls to distinguish a shared value from the inline one.
    paths = {}
    for name in u.all:
        if not name.startswith('_ZN9') or '13write_bincode28' not in name:
            continue
        poll = u.func(None, (name, '', 0, 0, 0))
        encode = u.child(poll, 67, '6encode')
        sized = u.child(encode, 146, '12encode_sized')
        require(identity(sized) == identity(u.child(encode, 212, '12encode_sized')),
                'two encode routes')
        shared = sized[3][41:48] == bytes.fromhex('4c8b3e4983c710')
        require(shared not in paths, 'two distinct encoders')
        paths[shared] = (poll, encode, sized)
        imports = [(k, a) for _, k, a, sym in encode[0].rela(encode[2])
                   if 'build_mode9ARGUMENTS' in sym[0]]
        require(imports == [(2, 20), (2, -4), (2, 20)], 'argument cache')
        u.child(encode, 71, '14with_scheduler')
    poll, encode, sized = paths[True]
    inline, reject, direct = paths[False]
    require(poll[3] == inline[3], 'shared poll code')
    group = {
        POLL: poll, ENCODE: encode, TWO_PASS: sized, REJECT: reject, INLINE: direct,
        SEND: u.child(poll, 120, '11write_timed'), FRAME: u.child(poll, 166, 'write_body'),
        SIZE: u.child(sized, 62, 'AbciStreamGreeting'), WRITE: u.child(sized, 187, 'AbciStreamGreeting'),
        ISIZE: u.child(direct, 55, 'AbciStreamGreeting'), IWRITE: u.child(direct, 180, 'AbciStreamGreeting'),
    }
    group[CHUNK] = u.child(group[FRAME], 24, 'transfer')
    group[TIMER] = u.child(group[CHUNK], 81, 'Option$LT$tokio..runtime..Timer')
    for left, right in ((SIZE, ISIZE), (WRITE, IWRITE)):
        require(identity(group[left]) == identity(group[right]), 'shared representation encoder')
    for off, pc, fragment in ((120, SEND, '11write_timed'), (166, FRAME, 'write_body')):
        require(identity(u.child(inline, off, fragment)) == identity(group[pc]), 'shared write path')
    for off, pc in [(52, 0x5ce8da0), (69, 0x5ce86d0)]:
        child = u.child(group[CHUNK], off, '9drop_slow')
        require(len(child[3]) == im.exact_fde(pc)[1]-pc, 'distinct runtime drops')
    report = dict(target_sha256=SHA256, native=observe(im), records=[], unmatched=[],
                  specialized_polls=dict(shared=sha(poll[3]), inline=sha(inline[3])))
    raw, pos, tested, redirected = [], 0, 0, 0
    for pc, edges in LINKS.items():
        fn = group[pc]
        entry = row(im, u, pc, fn, pos)
        entry['driver_cgus'] = 8
        require(entry['comparison']['relocation_qualified'], f'comparison at {pc:#x}')
        entry['bindings'] = []
        code = bytes.fromhex(entry['target'])
        masked = set()
        for r, dest in zip(fn[0].rela(fn[2]), edges, strict=True):
            masked.update(range(r[0], r[0]+4))
            entry['bindings'].append(bind(im, u, group, pc, code, r, dest))
            bad = bytearray(code)
            bad[r[0]] ^= 1
            require(compare(fn[3], bad, entry['relocations'])['relocation_qualified'], 'field mask')
            try:
                bind(im, u, group, pc, bad, r, dest)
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
    switch = report['records'][0]['bindings'][0]
    for index in range(4):
        bad = bytearray.fromhex(switch['table'])
        bad[index*4] ^= 1
        try:
            check_switch(bad, SWITCH, POLL, switch['offsets'])
        except ValueError:
            continue
        raise ValueError('corrupted dispatch')
    report['controls']['switch'] = 4
    for pc in (SEND, ENCODE, REJECT, SIZE, WRITE, ISIZE, IWRITE, TIMER):
        fn = group[pc]
        info = row(im, u, pc, fn, pos)
        require(info['comparison'] is None, f'review unequal extent at {pc:#x}')
        report['unmatched'].append(info)
        raw.append(fn[3].hex()+'\n')
        pos += len(fn[3])
    return report, ''.join(raw)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = run(args.directory)
    for file, data in [('records.json', json.dumps(report, indent=2)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE / file).write_text(data, encoding="utf-8")
        else:
            require((HERE / file).read_text(encoding="utf-8") == data, file+' differs')
    print(SHA256, report['summary'], report['controls'])
    print({k: len(v) for k, v in report['native'].items()})
    for key in ('records', 'unmatched'):
        for r in report[key]:
            c = r['comparison']
            print(key, hex(r['start']), r['end']-r['start'], r['source_size'],
                  (c['raw_equal_bytes'], c['non_relocation_bytes']-c['equal_non_relocation_bytes'])
                  if c else 'extent mismatch')
