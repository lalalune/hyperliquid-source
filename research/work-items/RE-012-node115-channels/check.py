"""RE-012 client worker, unbounded sender and two distinct MPSC receives."""
import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-tcp-stream-polls'))
from verify import (LOCATIONS, SHA256, Object, bind, compare, displacement, load_image,
                    objects, require, select, sha, stable)

WORKER, RECV, SEND = 0x5a7f6f0, 0x2ced6b0, 0x2ced920
WORD, FRAME = 0x2ccf230, 0x58193b0
LOCATIONS.update({0x644ee80, 0x64b0d50})
CALLS = {
    WORKER: [0x5a95819, 0x5a95d99], RECV: [0x2ce0ead, 0x2ce0ecd],
    FRAME: [0x5a7f905, 0x5a7f94c, 0x5aab389, 0x5aab3e3, 0x5aab419],
    WORD: [0x2ced7ae, 0x2ced7d3], 0x5ce91b0: [0x2ced7c3, 0x5a7f936],
    0x5cf3b90: [0x2ced879, 0x5a7ff03], 0x5ce5310: [0x5a7f9a6, 0x5a7f9f0],
    0x5a8e7c0: [0x5a7fed5], 0x5a50650: [0x5a7ff63], 0x5aab270: [0x5a7ff8a],
    0x5a8bd00: [0x5a7ff9e], 0x5ab2680: [0x5a7fc1a], 0x5ab2e60: [0x5a7fe1a],
    0x2c9f600: [0x2ced9ff, 0x2ceda21], 0x2ccfe50: [0x2ced986],
    0x5ab6df0: [0x5a6e328], 0x2b149d0: [0x2b1e252],
}
FIELDS = {
    0x2ced92d: 'f048ff4310', 0x2ceda04: 'f048ff4b10', 0x2ced956: 'f0490fb18ec0010000',
    0x2ced9a0: 'f04c09b810020000', 0x2ced7e3: 'f04983afc001000002',
    0x2ced7fe: 'f048ff4810', 0x5ab71ad: 'f048ff4810', 0x2b1e26e: 'f048ff4810',
    0x5a7f98b: 'f0410fb08c24c0010000', 0x5a7f9d5: 'f0410fb08c24c0010000',
    0x5a7ff25: '48d1e8493b8424e8010000', 0x5a7fb09: 'f048ff09',
    0x5a7fec4: 'f048ff08', 0x5a7fddf: '660f104118', 0x5a8e7e6: 'be28000000',
    0x581952d: '83e21f488d1452', 0x5819564: 'c7471001ca9a3b', 0x581956d: 'c7471000ca9a3b',
    0x2ccf38b: '83e21f488b14d1', 0x5a7ff0e: '4180bc24b801000001',
}
BRANCHES = {
    0x2ced7b7: (0x74, 0x2ced7de), 0x2ced7dc: (0x75, 0x2ced805),
    0x2ced7e1: (0x74, 0x2ced81c), 0x2ced80d: (0x75, 0x2ced82e),
    0x2ced81a: (0x73, 0x2ced82e), 0x2ced942: (0x85, 0x2ced9f5),
    0x5ab71a2: (0x74, 0x5ab71b2), 0x5a7f914: (0x84, 0x5a7f9ad),
    0x5a7f920: (0x85, 0x5a7f9b3), 0x5a7f95b: (0x74, 0x5a7f9ad),
    0x5a7f963: (0x84, 0x5a7ff0e), 0x5a7fa2a: (0x84, 0x5a7ff59),
    0x5a7ff17: (0x85, 0x5a7ffa8), 0x5a7ff30: (0x75, 0x5a7ffa8),
    0x5a7ff5d: (0x74, 0x5a7ff68), 0x5a7fec8: (0x85, 0x5a7f845),
    0x5a7fb0d: (0x85, 0x5a7f845),
}


def reject(fn, data, pos):
    changed = bytearray(data)
    changed[pos] ^= 1
    try:
        fn(changed)
    except ValueError:
        return
    raise ValueError('mutation accepted')


def observe(im):
    rel = im.relative()
    out = dict(target_sha256=SHA256, locations=[], calls=[], fields=[], branches=[],
               switches=[], spans=[], records=[])
    for pc, suffix, line, col in [
        (0x2ced8a1, 'net_utils/src/channel.rs', 97, 47),
        (0x2ced8bb, 'tokio/src/sync/mpsc/unbounded.rs', 167, 47),
        (0x5ab71d1, 'net_utils/src/channel.rs', 117, 30),
        (0x2b1e24b, 'net_utils/src/channel.rs', 117, 30),
        (0x5a7f805, 'node/src/consensus/network.rs', 242, 3),
        (0x5a7f81f, 'tokio/src/sync/mpsc/bounded.rs', 243, 47),
        (0x2ccf3b6, 'tokio/src/sync/mpsc/list.rs', 416, 45),
        (0x5819581, 'tokio/src/sync/mpsc/list.rs', 416, 45),
    ]:
        addr = displacement(pc, im.read(pc, 7), 3)
        path, l, c = im.location(addr, rel)
        require(path.endswith(suffix) and (l, c) == (line, col), 'location')
        out['locations'].append(dict(pc=pc, addr=addr, suffix=suffix, line=line, column=col))
    for target, sites in CALLS.items():
        for pc in sites:
            op = b'\xe8' if im.read(pc, 1) == b'\xe8' else b'\xff\x15'
            data = im.read(pc, len(op)+4)

            def check(raw):
                dest = displacement(pc, raw, len(op))
                require(raw.startswith(op) and (dest if len(op) == 1 else rel.get(dest)) == target,
                        f'call {pc:#x}')
                return dest

            operand = check(data)
            reject(check, data, len(op))
            out['calls'].append(dict(pc=pc, fde=im.fde(pc), raw=data.hex(),
                                     operand=operand, target=im.exact_fde(target)))
    for pc, hexdata in FIELDS.items():
        raw = im.read(pc, len(hexdata)//2)

        def check(data):
            require(data.hex() == hexdata, f'field {pc:#x}')

        check(raw)
        reject(check, raw, 0)
        out['fields'].append(dict(pc=pc, data=raw.hex()))
    for pc, (op, dest) in BRANCHES.items():
        prefix = bytes([op]) if op < 0x80 else bytes([15, op])
        raw = im.read(pc, 2 if op < 0x80 else 6)

        def check(data):
            delta = int.from_bytes(data[len(prefix):], 'little', signed=True)
            require(data.startswith(prefix) and pc+len(data)+delta == dest, f'branch {pc:#x}')

        check(raw)
        reject(check, raw, len(prefix)-1)
        reject(check, raw, len(prefix))
        out['branches'].append(dict(pc=pc, raw=raw.hex(), taken=dest, fallthrough=pc+len(raw)))
    for pc, table, edges in [
        (0x2ced6c8, 0x60c11c, [0x2ced6d8, 0x2ced8ae, 0x2ced8a1, 0x2ced6f2]),
        (0x2ced6ff, 0x60c12c, [0x2ced70f, 0x2ced8ca, 0x2ced8bb, 0x2ced719]),
        (0x5a7f70d, 0x939a0c, [0x5a7f71d, 0x5a7f812, 0x5a7f805, 0x5a7f7ce, 0x5a7fc0b, 0x5a7fe0b]),
        (0x5a7f7dc, 0x939a24, [0x5a7f7ec, 0x5a7f82e, 0x5a7f81f, 0x5a7f7fc]),
    ]:
        require(displacement(pc, im.read(pc, 7), 3) == table, 'table xref')
        data = im.read(table, len(edges)*4)

        def check_table(raw):
            require([table+n for n, in struct.iter_unpack('<i', raw)] == edges, 'table entry')

        check_table(data)
        require(all(im.fde(e) == im.fde(pc) for e in edges), 'table bounds')
        for at in range(0, len(data), 4):
            reject(check_table, data, at)
        out['switches'].append(dict(pc=pc, addr=table, data=data.hex(), targets=edges))
    for pc in [0x2ce0de0, 0x5a8e7c0, 0x5aab270, 0x5a8bd00, 0x5ab6df0]:
        start, end = im.exact_fde(pc)
        out['spans'].append(dict(start=start, end=end, raw=im.read(start, end-start).hex()))
    return out


def built(directory):
    release = directory / 'release'
    deps = release / 'deps'
    root, = (p.name for p in deps.glob('transport_channels-????????????????')
             if p.samefile(release / 'transport-channels'))
    net = [Object(p) for p in sorted(deps.glob(root+'.net_utils-*.o'))]
    driver = [Object(p) for p in sorted(deps.glob(root+'.transport_channels.*.o'))]
    rx = objects(directory, 'receive', 'receive')
    tokio = objects(directory, 'receive', 'tokio')
    return {
        WORD: select(rx, '4list11Rx$LT$T$GT$3pop', 0),
        FRAME: select(net, '4list11Rx$LT$T$GT$3pop', 0),
        RECV: select(rx, '7channel17Receiver$LT$T$GT$4recv28', 0),
        WORKER: select(driver, '8outbound3run28', 0),
        0x5ce91b0: select(tokio, 'AtomicWaker15register_by_ref', 0),
        SEND: select(driver, '7channel15Sender$LT$T$GT$4send', 0),
        0x5ab6df0: select(driver, '7channel17Receiver$LT$T$GT$13blocking_recv', 0),
    }


def replay(directory):
    im = load_image()
    im.read = lambda va, n: im.blob[im.offset(va):im.offset(va)+n]
    im.imports = {}
    out = observe(im)
    items = built(directory)
    total, chunks = 0, []
    for pc, (obj, name, sec, code) in items.items():
        _, end = im.exact_fde(pc)
        target = im.read(pc, end-pc)
        rel = list(obj.rela(sec))
        rows = [dict(offset=o, kind=k, addend=a) for o, k, a, _ in rel]
        record = dict(start=pc, end=end, target=target.hex(), target_body_sha256=sha(target),
                      source_body_sha256=sha(code), source_size=len(code), source_offset=total,
                      symbol=stable(name), relocations=rows, comparison=None)
        if pc in (SEND, 0x5ab6df0):
            record['scope'] = 'stand-in payload, different monomorphization'
        if pc == 0x5ce91b0:
            # Includes R_X86_64_TPOFF32. The registry does not authorize a
            # mask for this relocation. Keep the entire raw comparison.
            require(any(r['kind'] == 23 for r in rows), 'waker TLS operand')
            record['scope'] = 'raw only, including TLS offsets'
            record['comparison'] = compare(code, target, [])
        elif len(target) == len(code):
            for row in rows:
                if row['kind'] == 22:
                    row['relaxation'] = 'gottpoff-ie-le'
            record['comparison'] = compare(code, target, rows)
        if pc in (WORD, FRAME):
            require(record['comparison']['relocation_qualified'], 'pop mismatch')
            bindings = [bind(im, pc, target, obj, sec, r, ()) for r in rel]
            require([b['operand'] for b in bindings] ==
                    [0x64df4a0, 0x644ee80 if pc == WORD else 0x64b0d50, 0x64df830],
                    'pop helper or diagnostic')
            require(bindings[0]['object_symbol'] == '_rjem_sdallocx' and
                    'unwrap_failed' in bindings[2]['object_symbol'], 'pop helper identity')
            record['bindings'] = bindings
            reject(lambda b: require(compare(code, b, rows)['relocation_qualified'], 'opcode'), target, 0)
            for b in bindings:
                def check(data):
                    require(displacement(pc, data, b['offset']) == b['operand'], 'redirected operand')
                reject(check, target, b['offset'])
        if pc == RECV:
            require(sum('4list11Rx$LT$T$GT$3pop' in r[3][0] for r in rel) == 2, 'poll and repoll')
        chunks.append(code.hex()+'\n')
        total += len(code)
        out['records'].append(record)
    return out, ''.join(chunks)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, source = replay(args.directory)
    for filename, data in [('records.json', json.dumps(report, indent=2)+'\n'), ('rebuilt.hex', source)]:
        if args.write:
            (HERE / filename).write_text(data, encoding="utf-8")
        else:
            require((HERE / filename).read_text(encoding="utf-8") == data, filename+' differs')
    print(SHA256, len(report['calls']), 'calls, 20 fields, 34 branch, 18 dispatch, 2 opcode and 6 operand mutations')
    for r in report['records']:
        c = r['comparison']
        print(hex(r['start']), r['end']-r['start'], r['source_size'],
              (c['raw_equal_bytes'], c['non_relocation_difference_offsets']) if c else 'extent mismatch')
