"""Static #115 listener retry and timer replay against saved ThinLTO objects."""
from pathlib import Path
import argparse
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-tcp-stream-polls'))
from verify import (SHA256, Object, compare, cstring, displacement, load_image,
                    require, select, sha, stable)

# Two separately emitted paths, in virtual addresses. The operation, delay,
# cleanup and source location associations are tested independently.
POLL = (0x2a64130, 0x2b905a0)
TIMER = (0x2a90a50, 0x2c7f360)
CANCEL = (0x2ab0370, 0x2c96930)
ENTRY = (0x2abc7e0, 0x2ca0790)
DIRECT = {
    0x2aebdfb: POLL[0], 0x2a646a3: TIMER[0], 0x2b90b05: TIMER[1],
    0x2a649b4: 0x5cf2580, 0x2b90e16: 0x5cf2580,
    0x2a64854: 0x2a026d0, 0x2b90cb6: 0x2a026d0,
    0x2a64a91: CANCEL[0], 0x2b90ef3: CANCEL[1],
    0x2ab03fc: ENTRY[0], 0x2c969bc: ENTRY[1],
    0x2a90d23: ENTRY[0], 0x2c7f633: ENTRY[1],
    0x2ab03df: 0x2ab0780, 0x2c9699f: 0x2c96c90,
}
INDIRECT = {
    0x2a6481a: 0x475b3f0, 0x2b90c7c: 0x475b3f0,
    0x2a90c51: 0x5cf2150, 0x2c7f561: 0x5cf2150,
    0x2a90ce1: 0x5cf2d30, 0x2c7f5f1: 0x5cf2d30,
    0x2a64b05: 0x1680c30, 0x2b90f67: 0x1680c30,
    0x2ab0425: 0x635de30, 0x2c969e5: 0x635de30,
    0x2abc7ec: 0x5ceafd0, 0x2ca079c: 0x5ceafd0,
}
IMPORTS = {0x475b413: 'socket', 0x475b43e: 'setsockopt', 0x475b4cb: 'bind',
           0x475b4dc: 'listen', 0x475b50d: 'close', 0x2a649cf: 'close', 0x2b90e31: 'close',
           0x475b472: '__errno_location', 0x475b4f1: '__errno_location'}


def read(im, addr, n):
    pos = im.offset(addr)
    return im.blob[pos:pos+n]


def imported(im, slot):
    idx, = (i for at, kind, _, i in im.relocations() if at == slot and kind == 6)
    offset, = struct.unpack_from('<I', im.blob, im.named['.dynsym']['offset'] + idx*24)
    return cstring(im.blob, im.named['.dynstr']['offset'] + offset)


def call(im, ip, code):
    if ip in DIRECT:
        dest = displacement(ip, code, 1)
        require(code[0] == 0xe8 and dest == DIRECT[ip], 'direct call')
        return dict(target=im.exact_fde(dest))
    operand = displacement(ip, code, 2)
    require(code[:2] == b'\xff\x15', 'slot call')
    if ip in IMPORTS:
        require(imported(im, operand) == IMPORTS[ip], 'PLT import')
        return dict(slot=operand, name=IMPORTS[ip])
    require(im.relative().get(operand) == INDIRECT[ip], 'slot destination')
    return dict(slot=operand, target=im.exact_fde(INDIRECT[ip]))


def timer_tables(va, outer, inner, data):
    groups = [struct.unpack_from('<4i', data, i*16) for i in range(2)]
    offsets = [[base + d - va for d in entries] for base, entries in zip((outer, inner), groups)]
    require(offsets == [[0x2e, 0x304, 0x2f7, 0x4d], [0x6f, 0x320, 0x311, 0x287]], 'timer dispatch')
    return offsets


def evidence(im):
    record = dict(target_sha256=SHA256, functions=[], calls=[], tables=[], locations=[], data=[], records=[])
    for addr in POLL + TIMER + CANCEL + ENTRY + (0x475b3f0, 0x2a5e310):
        _, end = im.exact_fde(addr)
        data = read(im, addr, end-addr)
        record['functions'].append(dict(start=addr, end=end, sha256=sha(data), code=data.hex()))
    for ip in (DIRECT | INDIRECT | IMPORTS):
        code = read(im, ip, 5 if ip in DIRECT else 6)
        record['calls'].append(dict(pc=ip, caller=im.fde(ip), data=code.hex(), **call(im, ip, code)))
    for ip in (0x2a646a3, 0x2b90b05, 0x2a90c51, 0x2c7f5f1, 0x2ab03fc):
        data = bytearray(read(im, ip, 5 if ip in DIRECT else 6))
        data[-1] ^= 1
        try:
            call(im, ip, data)
        except ValueError:
            continue
        raise ValueError('changed call accepted')
    for i, (timer, table) in enumerate(zip(TIMER, [0x603368, 0x60af90])):
        for ip, base in [(timer+0x1e, table), (timer+0x5f, table+16)]:
            require(displacement(ip, read(im, ip, 7), 3) == base, 'jump table address')
        data = read(im, table, 32)
        offsets = timer_tables(timer, table, table+16, data)
        record['tables'].append(dict(start=table, data=data.hex(), offsets=offsets))
        for j in range(8):
            bad = bytearray(data)
            bad[j*4] ^= 1
            try:
                timer_tables(timer, table, table+16, bad)
            except ValueError:
                continue
            raise ValueError('changed timer entry')
        port_table = [0x607018, 0x60f8f2][i]
        lea = POLL[i]+0x49
        require(displacement(lea, read(im, lea, 7), 3) == port_table, 'port table')
        ports = struct.unpack('<7H', read(im, port_table, 14))
        require(ports == (4001, 4002, 4003, 4004, 4005, 3998, 3999), 'port order')
        record['tables'].append(dict(start=port_table, ports=ports))
        # Both specializations initialize the IPv4 port, the finite-loop
        # normalization, and the old and new indices in the same order.
        for pc, expected, meaning in (
            (POLL[i]+0x50, '0fb70441c74302000000006689430666c7030000', 'table lookup'),
            (POLL[i]+0x121, '4883f8014883d000', 'minimum attempt count'),
            ([0x2a64722, 0x2b90b84][i], '488d41014889435048898b90000000', 'zero-based index'),
            ([0x2a64705, 0x2b90b67][i], '488bbbd0000000488b07ff10488b4b50488b4358', 'release before recheck'),
            (CANCEL[i]+0x91, 'c6437800488bbb80000000488b07ff10', 'cancellation releases error'),
        ):
            expected = bytes.fromhex(expected)
            require(read(im, pc, len(expected)) == expected, meaning)
        require(read(im, POLL[i]+0x95, 10) == b'\x48\xb8' + struct.pack('<d', 2.0), 'seconds')
        require(read(im, POLL[i]+0xde, 8) == bytes.fromhex('48c74360ffffffff'), 'attempt limit')
    for addr, value in [
        (0x456b70, b'NodePort::listen'), (0x457be0, b'could not resolve to any address'),
        (0x4423df, b'\x1dAsyncSleepRetry::retry desc=[\xc0\x0a] n_tries=\xc0\x09 failed: \xc0\0'),
        (0x444d45, b'%async_sleep_retry retries exhausted: \xc0\0'),
        (0x434a4e, b'\xc0\x10 @@ [n_retries: \xc0\x01]\0'),
        (0x605542, b'called `Result::unwrap()` on an `Err` value'),
    ]:
        require(read(im, addr, len(value)) == value, 'diagnostic')
        record['data'].append(dict(start=addr, data=value.hex()))
    for addr, expected in [
        (0x2a641aa, 0x456b70), (0x2b9061a, 0x456b70), (0x2a648d9, 0x4423df),
        (0x2b90d3b, 0x4423df), (0x2a6431c, 0x444d45), (0x2b9078c, 0x444d45),
        (0x2a64379, 0x434a4e), (0x2b907e9, 0x434a4e), (0x2a64ae6, 0x605542),
        (0x2a6430d, 0x2a5e310), (0x2a64831, 0x457be0),
    ]:
        require(displacement(addr, read(im, addr, 7), 3) == expected, 'literal or formatter binding')
    for a, b, file, line, col in [
        (0x2a644c7, 0x2b90937, 'net_utils/src/async_sleep_retry.rs', 30, 44),
        (0x2a64af4, 0x2b90f56, 'net_utils/src/async_sleep_retry.rs', 32, 38),
        (0x2a644ee, 0x2b9095e, 'net_utils/src/async_sleep_retry.rs', 41, 62),
        (0x2a64512, 0x2b90982, 'net_utils/src/tcp/tcp_listener.rs', 11, 57),
        (0x2a90d47, 0x2c7f657, 'base/src/lu.rs', 63, 46),
        (0x2a90d61, 0x2c7f671, 'base/src/lu.rs', 74, 57),
        (0x2a90c45, 0x2c7f555, 'base/src/lu.rs', 75, 5),
        (0x2a64989, 0x2b90deb, 'tokio/src/net/tcp/listener.rs', 304, 22),
    ]:
        for addr in [a, b]:
            loc = displacement(addr, read(im, addr, 7), 3)
            path, l, c = im.location(loc, im.relative())
            require(path.endswith(file) and (l, c) == (line, col), f'location {addr:#x}')
            record['locations'].append(dict(pc=addr, address=loc, suffix=file, line=l, column=c))
    return record


def objects(directory):
    deps = directory / 'release/deps'
    root, = (p.name for p in deps.glob('listener_retry-????????????????')
             if p.samefile(deps.parent / 'listener-retry'))
    return {crate: [Object(p) for p in sorted(deps.glob(root+'.'+crate+sep+'*.o'))]
            for crate, sep in [('listener_retry', '.'), ('tokio', '-'), ('mio', '-')]}


def children(item, fragment):
    obj, _, sec, _ = item
    return [stable(sym) for _, _, _, (sym, *_) in obj.rela(sec) if fragment in sym]


def qualify(im, pc, code, item):
    obj, _, sec, _ = item
    rows = []
    for offset, kind, addend, (sym, *_) in obj.rela(sec):
        require(kind == 9 and addend == -4, 'GOTPCREL')
        slot = displacement(pc, code, offset)
        if pc == 0x475b3f0:
            require(IMPORTS[pc+offset-2] == sym, 'Mio import name')
            require(read(im, pc+offset-2, 2) == b'\xff\x15', 'Mio indirect call')
            require(displacement(pc, read(im, pc, len(code)), offset) == slot, 'Mio import slot')
            require(imported(im, slot) == sym, 'Mio target name')
            rows.append(dict(offset=offset, slot=slot, name=sym))
        else:
            require(pc == 0x2a5e310 and '9Formatter3pad' in sym, 'Display helper')
            require(offset == 16 and slot == 0x64df720 and im.relative()[slot] == 0x167fa70,
                    'Display formatter destination')
            rows.append(dict(offset=offset, slot=slot, name=stable(sym), target=im.exact_fde(0x167fa70)))
    require(len(rows) == (7 if pc == 0x475b3f0 else 1), 'binding count')
    return rows


def candidates(group, profile):
    def pick(name, crate='listener_retry'):
        return select(group[crate], name, 0)
    poll = pick('8listener6listen28')
    timer = pick('13sleep_seconds28')
    cancel = pick('drop_in_place$LT$listener_retry..listener..retry$LT$tokio..net..tcp..listener..TcpListener')
    display = pick('6StringNtNt')
    require(children(poll, '6StringNtNt') == [stable(display[1])], 'exhaustion Display')
    require(children(poll, '13sleep_seconds28') == [stable(timer[1])], 'delay edge')
    bind = pick('8listener11TcpListener9bind_addr', 'tokio')
    require(children(poll, '9bind_addr') == [stable(bind[1])], 'bind_addr edge')
    helpers = {0x475b3f0: pick('8listener11TcpListener4bind', 'mio'),
               0x2a5e310: display,
               0x5cf2150: pick('5sleep5sleep', 'tokio'),
               0x5cf2d30: pick('time..sleep..Sleep$u20$as', 'tokio'),
               0x5cf2580: pick('new_with_interest_and_handle', 'tokio')}
    for pc, parent, fragment in [
        (0x475b3f0, bind, '8listener11TcpListener4bind'),
        (0x5cf2580, bind, 'new_with_interest_and_handle'),
        (0x5cf2150, timer, '5sleep5sleep'),
        (0x5cf2d30, timer, 'time..sleep..Sleep$u20$as'),
    ]:
        require(children(parent, fragment) == [stable(helpers[pc][1])], 'child ' + fragment)
    items = {**dict.fromkeys(POLL, poll), **dict.fromkeys(TIMER, timer),
             **dict.fromkeys(CANCEL, cancel), **helpers}
    if profile == 'tokio153':
        entry = pick('drop_in_place$LT$core..option..Option$LT$tokio..runtime..Timer')
        items.update(dict.fromkeys(ENTRY, entry))
    return items


def replay(active, alternative):
    im = load_image()
    report = evidence(im)
    chunks, offset = [], 0
    for profile, directory in [('active', active), ('tokio153', alternative)]:
        for pc, item in candidates(objects(directory), profile).items():
            obj, name, sec, code = item
            _, end = im.exact_fde(pc)
            body = read(im, pc, end-pc)
            relocs = [dict(offset=a, kind=k, addend=b) for a, k, b, _ in obj.rela(sec)]
            r = dict(profile=profile, start=pc, end=end, symbol=stable(name),
                     source_offset=offset, source_size=len(code), source_body_sha256=sha(code),
                     target_body_sha256=sha(body), relocations=relocs, comparison=None)
            if pc in POLL:
                r['boundary_gap'] = 'caller-supplied SocketAddr and separate Tokio bind_addr'
            if len(code) == len(body):
                r['comparison'] = compare(code, body, relocs)
            if pc in (0x475b3f0, 0x2a5e310):
                require(r['comparison'] and r['comparison']['relocation_qualified'], 'helper mismatch')
                r['bindings'] = qualify(im, pc, body, item)
                changed = bytearray(body)
                changed[0] ^= 1
                require(not compare(code, changed, relocs)['relocation_qualified'], 'opcode mutation')
                for reloc in relocs:
                    changed = bytearray(body)
                    changed[reloc['offset']] ^= 1
                    require(compare(code, changed, relocs)['relocation_qualified'], 'field mask')
                    try:
                        qualify(im, pc, changed, item)
                    except ValueError:
                        continue
                    raise ValueError('changed helper operand accepted')
            chunks.append(code.hex() + '\n')
            offset += len(code)
            report['records'].append(r)
    return report, ''.join(chunks)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('active', type=Path)
    parser.add_argument('alternative', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = replay(args.active, args.alternative)
    for filename, data in [('records.json', json.dumps(report, indent=2)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE / filename).write_text(data, encoding="utf-8")
        else:
            require((HERE / filename).read_text(encoding="utf-8") == data, filename+' differs')
    print(SHA256, len(report['calls']), 'calls, 16 jump, 5 call and 2 x (2 opcode + 8 operand) mutations')
    print('profile address target_size source_size raw_equal unmasked_difference_offsets')
    for r in report['records']:
        c = r['comparison']
        result = [c['raw_equal_bytes'], c['non_relocation_difference_offsets']] if c else ['extent mismatch']
        print(r['profile'], hex(r['start']), r['end']-r['start'], r['source_size'], *result)
