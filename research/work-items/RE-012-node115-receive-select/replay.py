"""RE-012. Rebuild the node #115 peer selector and follow both receive edges."""
import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHANNELS = HERE.parent / 'RE-012-node115-channels'
sys.path.insert(0, str(CHANNELS))
from check import RECV, reject
from verify import (CONSTANTS, LOCATIONS, SHA256, bind, compare, displacement, load_image,
                    objects, require, select, sha, signed, stable)

CHOOSE, TICK, RESTORE, DESTROY, GUARD = 0x2ce0de0, 0x2cf08b0, 0x5cf2ff0, 0x5cdf410, 0x5cdf270
TLS = -0x1130
KEY = 0x64c6730
LOCATIONS.update({0x644f5f0, 0x644eeb0, 0x64c6648})
CONSTANTS[0x94c99c] = 61
# Each entry corresponds to one object relocation, in instruction order.
OPERANDS = {
    RECV: [0x60c11c, 0x60c12c, TLS, 0x26a05f0, 0x64e0510, 0x2ccf230, 0x64e0518,
           0x2ccf230, TLS, DESTROY, 0x64e0510, 0x64c6648, 0x64e0520, 0x64e02e8,
           0x644f5f0, 0x64e1360, 0x644f5f0, 0x64e1368, 0x644eeb0, 0x64e1360,
           0x644eeb0, 0x64e1368, 0x63f0a50, 0x64e0528, 0x63f0a50, 0x64df4c0],
    CHOOSE: [TLS, 0x26a05f0, 0x64e0510, 0x64c6648, 0x64e0520, KEY,
             0x5ce2080, TICK, RECV, RECV, TICK],
    RESTORE: [TLS, DESTROY, 0x64e0510],
    DESTROY: [0x64dfdc8, 0x64dfdb8, GUARD, 0x64df4c0],
    GUARD: [0x94c99c, 0x5cee210, 0x5cdfa40, 0x64e02e8],
}


def observe(im):
    rel = im.relative()
    out = dict(target_sha256=SHA256, spans=[], calls=[], checks=[], records=[])
    mutations = 0

    def fixed(pc, expected):
        nonlocal mutations
        if isinstance(expected, str):
            expected = bytes.fromhex(expected)
        data = im.read(pc, len(expected))

        def check(raw):
            require(raw == expected, f'field at {pc:#x}')

        check(data)
        for i in range(len(data)):
            reject(check, data, i)
        mutations += len(data)
        out['checks'].append(dict(pc=pc, raw=data.hex()))

    def call(pc, target, slot=None):
        nonlocal mutations
        op = b'\xe8' if slot is None else b'\xff\x15'
        data = im.read(pc, len(op)+4)

        def check(raw):
            addr = displacement(pc, raw, len(op))
            require(raw.startswith(op) and (addr == target if slot is None else
                    addr == slot and rel.get(slot) == target), f'call at {pc:#x}')

        check(data)
        reject(check, data, 0)
        reject(check, data, len(op))
        mutations += 2
        out['calls'].append(dict(pc=pc, fde=im.fde(pc), raw=data.hex(),
                                 slot=slot, target=im.exact_fde(target)))

    def span(pc, end):
        require(im.fde(pc) == im.fde(end-1), 'cross-FDE span')
        out['spans'].append(dict(start=pc, end=end, fde=im.fde(pc), raw=im.read(pc, end-pc).hex()))

    # The two inner loops have the same offsets until their error continuations.
    for seed, delta, flag, write_error, verify_error, release, panic in [
        (0x2acf35e, 0, 1, 0x2ad0475, 0x2ad051f, 0x2ad0514, 0x2ad0a12),
        (0x2ad332b, 0x4028, 0, 0x2ad449d, 0x2ad4532, 0x2ad4527, 0x2ad4a1f),
    ]:
        span(seed, seed+0x74)
        call(seed, 0x1564620, 0x64e11d8)
        fixed(seed+6, b'\x48\xb9'+struct.pack('<d', 10.0))
        fixed(seed+0x62, '4c89b34812000048c7835012000000000000')
        span(0x2ad019d+delta, 0x2ad041c+delta)
        span(write_error, release+6)
        fixed(0x2ad01a4+delta, 'c6837b12000000488d8be0110000488d9348120000488db380120000'
                              '48898b80120000c683a812000000488993b0120000488983b81200004889b3c0120000')
        call(0x2ad01f5+delta, CHOOSE)
        fixed(0x2ad01fa+delta, '80bc24'+('9001' if flag else '6001')+'0000030f840a020000')
        fixed(0x2ad0220+delta, '0fb6835812000085c00f842401000083f801')
        fixed(0x2ad0232+delta, b'\x0f\x85'+struct.pack('<i', panic-0x2ad0238-delta))
        fixed(panic, b'\x48\x8d\x3d'+struct.pack('<i', 0x6057eb-panic-7)+
              b'\x48\x8d\x15'+struct.pack('<i', 0x64478a0-panic-14))
        fixed(0x2ad0245+delta, '80bbc8110000040f84b4010000')
        call(0x2ad028b+delta, 0x2ae0920)
        fixed(0x2ad0298+delta, '4080fd450f8474010000')
        fixed(0x2ad0302+delta, bytes.fromhex('4080fd440f85')+
              struct.pack('<i', verify_error-0x2ad030c-delta))
        fixed(0x2ad030c+delta, '488b83501200004885c07521')
        call(0x2ad032c+delta, 0x4fac470, 0x64e7340)
        fixed(0x2ad0339+delta, '48ffc048c7c1ffffffff480f45c848898b50120000e9a3000000')
        fixed(0x2ad0363+delta, bytes.fromhex('48898380120000660f10401848c78388120000')+
              struct.pack('<I', flag)+b'\x48\xb8'+struct.pack('<d', 60.0))
        fixed(0x2ad0384+delta, '48898390120000488d831811000048898398120000660f1183a0120000'
                              'c6839815000000488dbb881200004c89e6')
        call(0x2ad03b2+delta, 0x2b7a290)
        fixed(0x2ad03b7+delta, 'a801755f')
        fixed(0x2ad03d3+delta, bytes.fromhex('4d85f60f85')+
              struct.pack('<i', write_error-0x2ad03dc-delta))
        fixed(0x2ad03dc+delta, '488b8380120000f048ff08750d488dbb80120000')
        call(0x2ad03f0+delta, 0x5a8e7c0, 0x64e4cb8)
        fixed(0x2ad03f6+delta, '80bb58120000007507c6837c12000000c6837c12000000e98bfdffff'
                              'b105eb06b107eb02b106')
        fixed(release-0x11, 'f048ff08')
        call(release, 0x5a8e7c0, 0x64e4cb8)
    for pc in [0x2ad04cf, 0x2ad44eb]:
        call(pc, 0x1456ae0)
    for pc in [0x2ad0683, 0x2ad4690]:
        call(pc, 0x2d4e730)
    fixed(0x6057eb, b'all branches are disabled and there is no else branch')
    fixed(0x44900c, b'\x1apeer verification failed: \xc0\0')
    fixed(0x6056de, b'dropping connection')
    fixed(0x2b7a2d6, '488b0bf20f104308')
    fixed(0x2b7a30a, '48894b28f20f114330')
    fixed(0x2b7a33d, '48894b58f20f114360')
    fixed(0x2b7b28c, 'f20f104360807b58007508f20f1005d1e88dfd')
    fixed(0x459b70, struct.pack('<d', 20.0))
    fixed(0x2ce0ea7, '498b364c89ff')
    fixed(0x2ce0ec7, '498b364c89ff')
    for pc in [0x2ce0ead, 0x2ce0ecd]:
        call(pc, RECV)
    for pc in [0x2ce0e84, 0x2ce0f04]:
        call(pc, TICK)
    call(0x2cf09c7, 0x2d4f790)
    call(0x2cf0986, 0x2d4f8b0)
    for address, suffix, line, col in [
        (0x64478a0, 'node/src/connections.rs', 292, 25),
        (0x644f5f0, 'net_utils/src/channel.rs', 97, 47),
        (0x644eeb0, 'tokio/src/sync/mpsc/unbounded.rs', 167, 47),
        (0x64c6648, 'tokio/src/task/coop/mod.rs', 397, 13),
    ]:
        path, l, c = im.location(address, rel)
        require(path.endswith(suffix) and (l, c) == (line, col), f'location at {address:#x}')
        out.setdefault('locations', []).append([address, suffix, l, c])
    out['native_mutations'] = mutations
    return out


def reference(item, offset):
    obj, _, sec, _ = item
    (name,) = [symbol[0] for i, _, _, symbol in obj.rela(sec) if i == offset]
    return name.removeprefix('.text.').removeprefix('unlikely.')


def key_accessor(group, selector):
    # The LocalKey parameter to LocalKey::with is a pointer to a function
    # pointer, not a Location. Resolve the corresponding object relocation.
    key = reference(selector, 126)
    (obj, sec), = [(o, s) for o in group for n, s, v, z, _ in o.symbols
                   if n == key and s and v == 0 and z == 8]
    ((at, kind, addend, (target, *_)),) = obj.rela(sec)
    require((at, kind, addend) == (0, 1, 0) and 'call_once' in target, 'local key')
    return select(group, target, 0)


def built(directory, out):
    root = objects(directory, 'stream', 'stream')
    tokio = objects(directory, 'stream', 'tokio')
    group = root + tokio
    rx = select(root, '7channel17Receiver$LT$T$GT$4recv28', 0)
    selectors, ticks = {}, {}
    for obj in root:
        for name, sec, value, size, kind in obj.symbols:
            if kind != 2 or '3tcp4peer3run28' not in name:
                continue
            driver = select(root, name, 0)
            code = driver[3]
            # Historical drivers passed Duration. The chunk writer uses
            # the target's separate f64 option tag at the same base.
            prefix = bytes.fromhex('48c783800100003c000000c78388010000')
            if prefix in code:
                require(code.count(prefix) == 1, 'caller deadline setup')
                start = code.index(prefix)
                ns = signed(code, start+len(prefix))
                require(ns in [0, 10**9], 'duration niche')
                tag = int(ns == 0)
                call = 358
                setup = dict(duration_ns_field=ns, deadline_bytes=code[start:start+21].hex())
            else:
                start = 0x206
                require(code[start:start+7] == bytes.fromhex('48c78380010000'), 'option store')
                tag = signed(code, start+7)
                require(tag in (0, 1), 'seconds option')
                end = start+11
                if tag or code[end:end+2] == bytes.fromhex('48b8'):
                    value = bytes.fromhex('48b8') + struct.pack('<d', 60.) + bytes.fromhex('48898388010000')
                    require(code[end:end+len(value)] == value, 'initialized seconds')
                    end += len(value)
                require(code[end:end+7] == bytes.fromhex('48898b90010000'), 'socket after option')
                require('11write_timed28' in reference(driver, end+32), 'timed frame call')
                call = 356
                setup = dict(seconds_tag=tag, deadline_bytes=code[start:end].hex())
            require(tag not in selectors and code[call] == 0xe8, 'caller mode')
            chooser = select(root, reference(driver, call+1), 0)
            require('poll_fn..PollFn' in chooser[1], 'wrong selector')
            for at in [206, 238]:
                require(reference(chooser, at) == rx[1], 'wrong receive edge')
            tick = select(root, reference(chooser, 165), 0)
            require(reference(chooser, 293) == tick[1] and 'unfold..Unfold' in tick[1]
                    and '13sleep_seconds' in reference(tick, 104), 'wrong tick edge')
            selectors[tag], ticks[tag] = chooser, tick
            out.setdefault('driver', []).append(dict(
                **setup, selector_call=code[call:call+5].hex(), body_size=size, body_sha256=sha(code)))
    out['driver'].sort(key=lambda d: d.get('duration_ns_field', -d.get('seconds_tag', 0)))
    for pair in (selectors, ticks):
        a, b = pair[1], pair[0]
        require(a[1] != b[1] and a[3] == b[3], 'two concrete copies')
        def signature(item):
            return [(i, k, add, stable(sym[0])) for i, k, add, sym in item[0].rela(item[2])]
        require(signature(a) == signature(b), 'different edges')
    chooser = selectors[1]
    restore = select(tokio, reference(rx, 583), 0)
    destroy = select(tokio, reference(rx, 413), 0)
    require('RestoreOnPending' in restore[1] and reference(restore, 51) == destroy[1]
            and '7destroy' in destroy[1] and reference(rx, 164) == reference(chooser, 62)
            and reference(rx, 164) != destroy[1], 'two distinct destructor references')
    guard = select([destroy[0]], reference(destroy, 59), 0)
    require('abort_on_dtor_unwind' in guard[1], 'unwind guard')
    accessor = key_accessor(group, chooser)
    require(reference(accessor, 38) == destroy[1], 'key destructor')
    return {
        RECV: rx, CHOOSE: chooser, DESTROY: destroy, GUARD: guard, RESTORE: restore,
        TICK: ticks[1], 0x5cf32b0: accessor,
        0x5cf3b90: select(tokio, reference(rx, 459), 0),
        0x2ccf230: select(root, reference(rx, 255), 0),
        0x5cdfa40: select([guard[0]], reference(guard, 27), 0),
    }


def qualify(im, pc, target, item, rows):
    obj, name, sec, code = item
    comparison = compare(code, target, rows)
    require(comparison['relocation_qualified'], f'function mismatch {pc:#x}')
    bindings = []
    for operand, reloc in zip(OPERANDS[pc], obj.rela(sec), strict=True):
        at, kind, _, (symbol, *_) = reloc

        def check(data):
            address = signed(data, at) if kind == 22 else displacement(pc, data, at)
            require(address == operand, f'operand {pc:#x}+{at}')

        check(target)
        reject(check, target, at)
        if operand == KEY:
            require(im.relative()[KEY] == 0x5cf32b0 and im.read(KEY, 8) == bytes(8), 'TLS key')
            entry = dict(offset=at, operand=KEY, object_symbol=stable(symbol),
                         accessor=im.exact_fde(0x5cf32b0))
        else:
            entry = bind(im, pc, target, obj, sec, reloc, ())
        if kind == 22:
            require('7context7CONTEXT' in symbol, 'cooperative budget context')
            reject(lambda data: compare(code, data, rows), target, at-1)
        if 'switch_bytes' in entry:
            table = bytes.fromhex(entry['switch_bytes'])
            def dispatch(raw):
                require([operand+signed(raw, i)-pc for i in range(0, 16, 4)] == entry['offsets'],
                        'wrong resume target')
            for delta in range(0, 16, 4):
                reject(dispatch, table, delta)
        bindings.append(entry)
    # Corrupt every compared instruction byte independently.
    excluded = {i for row in rows for i in range(row['offset']-(3 if row['kind'] == 22 else 0),
                                                row['offset']+4)}
    require(len(excluded) == comparison['relocation_bytes'], 'relocation mask')
    for i in set(range(len(code))) - excluded:
        reject(lambda b: require(compare(code, b, rows)['relocation_qualified'], 'opcode'), target, i)
    return comparison, bindings


def replay(directory):
    im = load_image()
    im.read = lambda va, n: im.blob[im.offset(va):im.offset(va)+n]
    im.imports = {}
    out = observe(im)
    chunks, total = [], 0
    for pc, item in built(directory, out).items():
        obj, name, sec, code = item
        _, end = im.exact_fde(pc)
        target = im.read(pc, end-pc)
        rows = [dict(offset=i, kind=k, addend=a) for i, k, a, _ in obj.rela(sec)]
        record = dict(start=pc, end=end, target=target.hex(), target_body_sha256=sha(target),
                      source_body_sha256=sha(code), source_offset=total, source_size=len(code),
                      symbol=stable(name), relocations=rows, comparison=None)
        if pc in OPERANDS:
            for row in rows:
                if row['kind'] == 22:
                    row['relaxation'] = 'gottpoff-ie-le'
            record['comparison'], record['bindings'] = qualify(im, pc, target, item, rows)
        else:
            require(len(code) != len(target), 're-evaluate prior mismatch')
        if pc == RECV:
            original = json.loads((CHANNELS/'records.json').read_text(encoding="utf-8"))['records'][2]
            require(original['start'] == RECV and original['target'] == target.hex()
                    and original['source_size'] == 609, 'original isolated receive')
            out['isolated_receive_sha256'] = original['source_body_sha256']
        out['records'].append(record)
        chunks.append(code.hex()+'\n')
        total += len(code)
    return out, ''.join(chunks)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    report, source = replay(args.directory)
    expected = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
    if 'seconds_tag' in report['driver'][0]:
        # The original f64 None call elided the payload. Require the exact
        # corresponding driver and relocation layout for each saved build.
        width = len(bytes.fromhex(report['driver'][1]['deadline_bytes']))
        file = 'initialized-driver.json' if width == 28 else 'seconds-driver.json'
        expected['driver'] = json.loads((HERE / file).read_text(encoding="utf-8"))
    require(json.loads(json.dumps(report)) == expected, 'records.json differs')
    require((HERE / 'rebuilt.hex').read_text(encoding="utf-8") == source, 'rebuilt.hex differs')
    print(SHA256, len(report['calls']), 'calls,', report['native_mutations'], 'native mutations')
    for r in report['records']:
        c = r['comparison']
        print(hex(r['start']), r['end']-r['start'], r['source_size'],
              (c['raw_equal_bytes'], c['non_relocation_bytes'],
               c['non_relocation_difference_offsets']) if c else 'extent mismatch')
