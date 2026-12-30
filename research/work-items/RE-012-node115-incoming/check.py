"""RE-012 static accept/retry edges, complete target FDEs and build comparisons."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-listener-retry'))
from replay import children, imported, read
from verify import (SHA256, bind, compare, displacement, load_image, objects,
                    require, select, sha, stable)

POLLS = (0x2afae20, 0x2cc02d0)
ACCEPT = 0x475b050
STREAM = 0x4784d00
ERROR = 0x2a026d0
REGISTER = 0x5cf24b0

# Each displacement is relative to the start of its own dispatch table.
TABLES = {
    0x604394: (0x2afae4b, [0x2afae5b, 0x2afafa9, 0x2afafb6, 0x2afae77, 0x2afb0ec]),
    0x6043a8: (0x2afae91, [0x2afaea9, 0x2afafd5, 0x2afafc3, 0x2afaeb1]),
    0x6043b8: (0x2afaec6, [0x2afaedb, 0x2afaff9, 0x2afafe7, 0x2afaee3]),
    0x6043c8: (0x2afaf05, [0x2afaf15, 0x2afb00b, 0x2afb01d, 0x2afaf2f, 0x2afb415]),
    0x6043dc: (0x2afaf49, [0x2afaf59, 0x2afb04b, 0x2afb02f, 0x2afaf6c]),
    0x6043ec: (0x2afaf86, [0x2afaf96, 0x2afb07e, 0x2afb067, 0x2afb29a]),
    0x60bc80: (0x2cc02fb, [0x2cc030b, 0x2cc0450, 0x2cc045d, 0x2cc0322, 0x2cc0599]),
    0x60bc94: (0x2cc033c, [0x2cc0354, 0x2cc047c, 0x2cc046a, 0x2cc035c]),
    0x60bca4: (0x2cc0376, [0x2cc0386, 0x2cc04a0, 0x2cc048e, 0x2cc038f]),
    0x60bcb4: (0x2cc03b1, [0x2cc03c1, 0x2cc04b2, 0x2cc04c4, 0x2cc03db, 0x2cc08bd]),
    0x60bcc8: (0x2cc03f0, [0x2cc0400, 0x2cc04f1, 0x2cc04d6, 0x2cc0413]),
    0x60bcd8: (0x2cc042d, [0x2cc043d, 0x2cc0527, 0x2cc050c, 0x2cc0743]),
}
CALLS = {
    POLLS[0]: [0x2ad5dfd, 0x2ad69dd],
    POLLS[1]: [0x2cde24e, 0x2cde26b, 0x2cde285, 0x2cde2d0, 0x2cde2ee, 0x2cde309,
               0x2cde35d, 0x2cde398, 0x2cde3c9],
    ACCEPT: [0x2afb455, 0x2cc0958],
    REGISTER: [0x2afb526, 0x2cc0a29],
    ERROR: [0x2afb6bb, 0x2cc0baf],
    0x2a02070: [0x2afb5aa, 0x2cc0ab0],
    0x26ead80: [0x2afb5b7, 0x2cc0abd],
    0x2a90a50: [0x2afb0fe],
    0x2c7f360: [0x2cc05ab],
    0x2abc7e0: [0x2afb154],
    0x2ca0790: [0x2cc0601],
}
SLOTS = {STREAM: [0x2afb7c7, 0x2cc0cbb],
         0x5c700a0: [0x2afb3a7, 0x2cc084e], 0x5cf2b50: [0x2afb4fd, 0x2cc0a00]}
IMPORTS = {'accept4': [0x475b074], '__errno_location': [0x475b0a5],
           'close': [0x475b142, 0x2afb545, 0x2cc0a48, 0x2afb5c5, 0x2cc0acb]}


def check_table(addr, data):
    destinations = [addr+d for d, in struct.iter_unpack('<i', data)]
    require(destinations == TABLES[addr][1], 'dispatch destination')


def operand(pc, data, opcode):
    require(data.startswith(opcode), 'opcode')
    return displacement(pc, data, len(opcode))


def reject_change(check, data, offset):
    bad = bytearray(data)
    bad[offset] ^= 1
    try:
        check(bad)
    except ValueError:
        return
    raise ValueError('undetected mutation')


def evidence(im):
    out = dict(target_sha256=SHA256, calls=[], tables=[], locations=[], decisions=[], records=[])
    for table, (pc, destinations) in TABLES.items():
        require(operand(pc, read(im, pc, 7), b'\x48\x8d\x0d') == table, 'LEA table')
        data = read(im, table, 4*len(destinations))
        check_table(table, data)
        require(all(im.fde(d) == im.fde(pc) for d in destinations), 'foreign dispatch')
        for offset in range(0, len(data), 4):
            reject_change(lambda b: check_table(table, b), data, offset)
        out['tables'].append(dict(pc=pc, start=table, data=data.hex(), destinations=destinations))
    for kind, group in [('direct', CALLS), ('indirect', SLOTS), ('import', IMPORTS)]:
        op = b'\xe8' if kind == 'direct' else b'\xff\x15'
        for target, sites in group.items():
            for pc in sites:
                data = read(im, pc, len(op)+4)
                addr = operand(pc, data, op)
                if kind == 'direct':
                    require(addr == target, 'direct destination')
                elif kind == 'indirect':
                    require(im.relative()[addr] == target, 'relative slot')
                else:
                    require(imported(im, addr) == target, 'import binding')
                out['calls'].append(dict(pc=pc, caller=im.fde(pc), data=data.hex(), kind=kind,
                                         operand=addr, callee=target if kind == 'import' else im.exact_fde(target)))
    for sites, file, line, col in [
        ([0x2afafc3, 0x2afafd5, 0x2cc046a, 0x2cc047c], 'net_utils/src/tcp/tcp_listener.rs', 17, 67),
        ([0x2afafe7, 0x2afaff9, 0x2cc048e, 0x2cc04a0], 'tokio/src/net/tcp/listener.rs', 162, 71),
        ([0x2afb4f6, 0x2afb50a, 0x2cc09f9, 0x2cc0a0d], 'tokio/src/net/tcp/stream.rs', 164, 18),
    ]:
        for pc in sites:
            addr = displacement(pc, read(im, pc, 7), 3)
            path, l, c = im.location(addr, im.relative())
            require(path.endswith(file) and (l, c) == (line, col), 'source coordinate')
            out['locations'].append(dict(pc=pc, addr=addr, suffix=file, line=l, column=c))
    for i in range(2):
        literal = [0x606ec3, 0x60f89e][i]
        pc = [0x2afb59e, 0x2cc0aa4][i]
        require(operand(pc, read(im, pc, 7), b'\x48\x8d\x3d') == literal, 'IPv6 message')
        require(read(im, literal, 9) == b'ip not v4', 'rejection')
        for pc, op, dest in [
            ([0x2afb594, 0x2cc0a9a][i], '41f6c7010f84', [0x2afb779, 0x2cc0c6d][i]),
            ([0x2afb740, 0x2cc0c34][i], '4983fc020f84', [0x2afb0cd, 0x2cc057a][i]),
            ([0x2afb5da, 0x2cc0ae0][i], '4889e848c1e82083f80b0f85', [0x2afb691, 0x2cc0b82][i]),
        ]:
            opcode = bytes.fromhex(op)
            data = read(im, pc, len(opcode)+4)
            def check(code):
                require(operand(pc, code, opcode) == dest, 'branch')
            check(data)
            reject_change(check, data, len(opcode)-1)
            reject_change(check, data, len(opcode))
            out['decisions'].append(dict(pc=pc, data=data.hex(), taken=dest, fallthrough=pc+len(data)))
        for ip, value in [
            ([0x2afb7ae, 0x2cc0ca2][i], bytes.fromhex('488b83')+struct.pack('<I', 0xd8+i*32)+bytes.fromhex('8b4820')),
            ([0x2afb0d4, 0x2cc0581][i], b'\x48\xb8'+struct.pack('<d', 1.0)),
            ([0x2afb89f, 0x2cc0d64][i], bytes.fromhex('48c70002000000b004')),
            ([0x2afb159, 0x2cc0606][i], bytes.fromhex('488bbb')+struct.pack('<I', 0xd0+i*32)+bytes.fromhex('488b07ff10')),
        ]:
            require(read(im, ip, len(value)) == value, f'accept edge {ip:#x}')
    return out


def compare_all(directory):
    im = load_image()
    out = evidence(im)
    im.imports = {r['operand']: r['callee'] for r in out['calls'] if r['kind'] == 'import'}
    groups = {c: objects(directory, 'incoming', c) for c in ['incoming', 'mio', 'tokio']}
    poll = select(groups['incoming'], '8Listener6accept28', 0)
    rebuilt = dict.fromkeys(POLLS, poll)
    for addr, crate, fragment in [
        (ACCEPT, 'mio', '3sys4unix3tcp6accept'),
        (REGISTER, 'tokio', 'new_with_interest_and_handle'),
        (STREAM, 'incoming', 'Stream$LT$S$GT$3new'),
        (ERROR, 'incoming', 'anyhow..Error$GT$4from'),
    ]:
        item = select(groups[crate], fragment, 0)
        require(children(poll, fragment) == [stable(item[1])], 'accept child ' + fragment)
        rebuilt[addr] = item
    baseline = json.loads((HERE.parent / 'RE-012-node115-tcp-stream-polls/records.json').read_text(encoding="utf-8"))
    require(baseline['target_sha256'] == SHA256, 'stream target')
    chunks, offset = [], 0
    for pc, (obj, name, sec, code) in rebuilt.items():
        _, end = im.exact_fde(pc)
        target = read(im, pc, end-pc)
        rel = list(obj.rela(sec))
        rows = [dict(offset=o, kind=k, addend=a) for o, k, a, _ in rel]
        record = dict(start=pc, end=end, target_body_sha256=sha(target), target=target.hex(),
                      source_offset=offset, source_size=len(code), source_body_sha256=sha(code),
                      symbol=stable(name), relocations=rows, comparison=None)
        if len(code) == len(target):
            comparison = compare(code, target, rows)
            record['comparison'] = comparison
            if pc in (STREAM, ERROR, ACCEPT):
                require(comparison['relocation_qualified'], 'unmasked differences')
                record['bindings'] = [bind(im, pc, target, obj, sec, r, ()) for r in rel]
                reject_change(lambda b: require(compare(code, b, rows)['relocation_qualified'], 'opcode'), target, 0)
            if pc in (STREAM, ERROR):
                earlier, = [r for r in baseline['records'] if r['start'] == pc]
                require(earlier['bindings'] == json.loads(json.dumps(record['bindings'])),
                        f'stream binding changed at {pc:#x}')
            if pc == ACCEPT:
                require(len(rel) == 3, 'accept import count')
                for at, k, a, (sym, *_) in rel:
                    require((k, a) == (9, -4) and pc+at-2 in IMPORTS[sym], 'Mio import')
                    def check(data):
                        slot = displacement(pc, data, at)
                        require(im.imports.get(slot) == sym, 'accept binding changed')
                    check(target)
                    reject_change(check, target, at)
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
    print(SHA256, len(report['calls']), 'calls, 52 dispatch, 12 branch, 3 opcode and 3 import mutations')
    print('address target_size source_size raw_equal unmasked_difference_offsets')
    for row in report['records']:
        comp = row['comparison']
        result = [comp['raw_equal_bytes'], comp['non_relocation_difference_offsets']] if comp else ['extent mismatch']
        print(hex(row['start']), row['end']-row['start'], row['source_size'], *result)
