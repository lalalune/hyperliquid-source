"""RE-012. Offline proof of the LZ4 sampled timing registry on Linux x86-64 #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
from replay import SHA256, Units, compare, displacement, image, require, row, sha, stable
from verify import timing

HASH, SIP, RECORD, GROW = 0x4767440, 0x4767140, 0x47855c0, 0x47649a0
DRAW, UPDATE = 0x1562120, 0x1547530
CALLS = {
    HASH: [0x4785646, 0x4764bfb, 0x4764d80],
    SIP: [0x47674a7, 0x47674be],
    RECORD: [0x2b7a696, 0x5ab5f70, 0x2b79c3b],
    GROW: [0x47859a0], DRAW: [0x47855f7, 0x4784c35],
    0x1548bb0: [0x47857a6], UPDATE: [0x47858c4],
    0x15474d0: [0x1548cb6], 0x5c842e0: [0x2b7a358, 0x2b7a5e1],
    0x5c84210: [0x2b7a625],
}
FIELDS = {
    0x47855d8: '488b07f048017010488b4708f048015010488b4710f048ff4010',
    0x47855f2: 'bf32000000ff152bbad50184c0',
    0x47856a9: '4d69c0680200004238ac0798fdffff750b664639bc079afdffff7426',
    0x47858b9: 'be01000000f30f7e442408ff1546b7d501',
    0x15475b1: '80bb5c02000001751cb9320000004c89f048f7e1',
    0x15474e3: '0fb64348488d0de2fcf1fef20f1004c1',
    0x1548cb6: 'ff154c83f904f20f10542410f20f59d0',
    0x1548dcc: 'f20f10442410f2410f1186180200004188ae5d020000',
}


def native(im):
    earlier = HERE.parent / 'RE-012-node115-tcp-stream-polls' / 'timing.json'
    original = timing(im)
    require(json.dumps(original, indent=2)+'\n' == earlier.read_text(), 'codec and port trace')
    evidence = dict(tcp_timing_sha256=sha(earlier.read_bytes()), calls=[], spans=[],
                    selector=original['selector'])
    for dest, sites in CALLS.items():
        for pc in sites:
            ins = im.read(pc, 6)
            if ins[0] == 0xe8:
                ins = ins[:5]
                slot, target = None, displacement(pc, ins, 1)
            else:
                require(ins[:2] == b'\xff\x15', 'indirect call')
                slot = displacement(pc, ins, 2)
                target = im.relative()[slot]
            require(dest == target, f'call at {pc:#x}')
            evidence['calls'].append(dict(pc=pc, source=im.fde(pc), data=ins.hex(), slot=slot,
                                          destination=im.exact_fde(target)))
    for pc, expected in FIELDS.items():
        data = im.read(pc, len(expected)//2)
        require(data.hex() == expected, f'field at {pc:#x}')
        evidence['spans'].append(dict(pc=pc, source=im.fde(pc), data=data.hex()))
    require(im.relative()[0x64e0918] == 0x64f06c0, 'static config')
    factors = im.read(0x4671d0, 79*8)
    values = struct.unpack('<79d', factors)
    require((values.count(1.0), values.count(5.0)) == (18, 61) and
            values[33:36:2] == (5.0, 1.0), 'configuration selector')
    evidence['factors'] = factors.hex()
    return evidence


def unique(u, fragment):
    names = [n for n, defs in u.all.items() if n.startswith('_ZN9net_utils')
             and fragment in n and len(defs) == 1 and defs[0][4] == 2]
    require(len(names) == 1, 'one function '+fragment)
    return u.func(None, (names[0], '', 0, 0, 0))


def literal(im, u, fn, off, address, size):
    obj, _, sec, _ = fn
    (_, k, a, sym), = (r for r in obj.rela(sec) if r[0] == off)
    owner, section, index = u.data(obj, sym)
    value = owner.data[section][index:index+size]
    require(k == 2 and a == -4 and len(value) == size and value == im.read(address, size),
            f'constant at {address:#x}')
    return dict(offset=off, address=address, data=value.hex())


def paths(im, u):
    r = unique(u, '10read_bytes28')
    w = unique(u, '11write_timed28')
    record = u.child(r, 4395, '11Compression6record')
    require(record == u.child(w, 852, '11Compression6record'), 'shared timing recorder')
    bindings = []
    for root, first, codec, fragment, last, sub, units in [
        (r, 4018, 4049, 'node115_lz4_decode', 4249, 4303, 4347),
        (w, 255, 282, 'compress_prepend_size', 699, 762, 806),
    ]:
        now = u.child(root, first, '8Timespec3now')
        require(now == u.child(root, last, '8Timespec3now'), 'two clock readings')
        body = u.child(root, codec, fragment)
        diff = u.child(root, sub, '12sub_timespec')
        constants = [literal(im, u, root, units+delta, pc, length) for delta, pc, length in
                     [(0, 0x458d50, 8), (7, 0x451210, 16), (15, 0x450170, 16)]]
        bindings.append(dict(poll=stable(root[1]), length=len(root[3]), sha256=sha(root[3]),
                             offsets=[first, codec, last, sub], constants=constants,
                             helpers=[stable(f[1]) for f in (now, body, diff)]))
    sample = u.child(record, 60, '13sample_one_in')
    require(record[3][15:41] == im.read(0x47855d8, 26) and
            record[3][54:60] == bytes.fromhex('bf32000000e8') and
            record[3][64:68] == bytes.fromhex('84c00f84'), 'counts before sampling')
    require(sample[3][0x157:0x17a] == im.read(0x1562273, 35), 'full-width modulo')
    ctor = u.child(record, 318, '6Timing3new')
    update = u.child(record, 509, '13ObserverStats6record')
    require(u.child(ctor, 129, 'Utc3now') == u.child(ctor, 140, 'Utc3now'), 'constructor clocks')
    bindings.append(dict(constructor=stable(ctor[1]), code=ctor[3].hex(), literals=[
        literal(im, u, ctor, off, addr, length) for off, addr, length in
        [(17, 0x7e1c9e, 3), (24, 0x7e1c9c, 2), (97, 0x44f828, 14), (164, 0x452ea0, 16)]]))
    selector = ctor[3][0x90:0xa1]
    require(selector == bytes.fromhex('81c55ef0ffff31c0f7c5fdff00000f94c0'), 'port predicate')
    delta, = struct.unpack_from('<i', selector, 2)
    mask, = struct.unpack_from('<I', selector, 10)
    require([p for p in range(65536) if (p + delta) & mask == 0] == [4002, 4004], 'Rust ports')
    grow = u.child(record, 759, '14reserve_rehash')
    key = u.child(record, 127, '8hash_one')
    for off in [604, 993]:
        require(key == u.child(grow, off, '8hash_one'), 'rehash must use the same key')
    sip = u.child(key, 104, 'Hasher5write')
    require(sip == u.child(key, 127, 'Hasher5write'), 'hash writer')
    require(key[3][73:80] == bytes.fromhex('0fb6060fb76e02') and
            key[3][95:100] == bytes.fromhex('ba08000000') and
            key[3][118:123] == bytes.fromhex('ba02000000'), 'hash write sizes')
    return {HASH:key, SIP:sip, RECORD:record, GROW:grow, DRAW:sample, UPDATE:update}, bindings


def bind(im, u, key, off, code, expected):
    require(displacement(HASH, code, off) == expected, 'hash operand')
    if expected == SIP:
        child = u.child(key, off, 'Hasher5write')
        require(child[3] == im.read(expected, im.exact_fde(expected)[1]-expected), 'sip body')
        return dict(offset=off, address=expected, child=sha(child[3]))
    return literal(im, u, key, off, expected, 16)


def run(directory):
    im = image()
    u = Units(directory, 'lz4-timing')
    info = dict(target_sha256=SHA256, native=native(im))
    funcs, info['paths'] = paths(im, u)
    pos, raw = 0, []
    info['records'], info['supporting'] = [], []
    for pc, fn in funcs.items():
        entry = row(im, u, pc, fn, pos)
        if pc == HASH:
            require(entry['comparison']['relocation_qualified'], 'hash bytes')
            require([r['kind'] for r in entry['relocations']] == [2, 2, 4, 4], 'field types')
            masked = set()
            body = bytes.fromhex(entry['target'])
            entry['bindings'] = []
            for rel, target in zip(entry['relocations'], [0x4522f0, 0x4511c0, SIP, SIP], strict=True):
                off = rel['offset']
                masked.update(range(off, off+4))
                entry['bindings'].append(bind(im, u, fn, off, body, target))
                bad = bytearray(body)
                bad[off] ^= 1
                require(compare(fn[3], bad, entry['relocations'])['relocation_qualified'], 'mask')
                try:
                    bind(im, u, fn, off, bad, target)
                except ValueError:
                    continue
                raise ValueError('redirect accepted')
            for i in set(range(len(body))) - masked:
                bad = bytearray(body)
                bad[i] ^= 1
                require(not compare(fn[3], bad, entry['relocations'])['relocation_qualified'],
                        'mutation outside field')
            info['controls'] = dict(unmasked=len(body)-len(masked), redirects=len(entry['bindings']))
            info['records'].append(entry)
        elif pc == SIP:
            require(entry['comparison']['raw_equal'], 'existing SipHash writer')
            info['supporting'].append(entry)
        else:
            require(entry['comparison'] is None, f'check extent at {pc:#x}')
            info['supporting'].append(entry)
        raw.append(fn[3].hex()+'\n')
        pos += len(fn[3])
    return info, ''.join(raw)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--fixture', type=Path, help='stdout of the elapsed example')
    args = parser.parse_args()
    report, raw = run(args.directory)
    for name, data in [('records.json', json.dumps(report, indent=2)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE / name).write_text(data)
        else:
            expected = (HERE / name).read_text()
            if name == 'records.json' and data != expected:
                # The timed admission build places the same shared draw under
                # ip_semaphore::timing. Check the entire alternative record.
                pinned = json.loads(expected)
                draw, = (r for r in pinned['supporting'] if r['start'] == DRAW)
                require(draw['symbol'] == '_ZN9net_utils12ip_semaphore13sample_one_in', 'original draw')
                draw['symbol'] = '_ZN9net_utils12ip_semaphore6timing13sample_one_in'
                expected = json.dumps(pinned, indent=2)+'\n'
            require(expected == data, name+' changed')
    if args.fixture:
        factors = struct.unpack('<79d', bytes.fromhex(report['native']['factors']))
        expected = ''.join(str(int(f)) for f in factors)
        require(args.fixture.read_text().splitlines() == [
            '7 compressed blocks, 7 draws, 5 selected, 7 IP rows, 2 timing keys',
            'Factors ' + expected], 'in-memory fixture or selector factor mismatch')
        print('In-memory codec trace and all 79 configuration factors verified')
    print(SHA256, report['controls'], len(report['native']['calls']), 'calls')
    for r in report['records'] + report['supporting']:
        print(hex(r['start']), r['end']-r['start'], r['source_size'],
              r['comparison']['raw_equal_bytes'] if r['comparison'] else 'extent mismatch')
