"""Node #115 duplicate registration, random output name and Debug hash."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
reg = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-registration/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

cal, read, Build = (reg[k] for k in ('cal', 'read_at', 'Build'))
RETRY, SUFFIX, NAME = 0x1560ab0, 0x1564620, 0x1501360
LOCK, COUNTER = reg['LOCK'], 0x64fff30
METHODS = {
    RETRY: ('5retry17h', 'register with one retry'),
    SUFFIX: ('12fresh_suffix17h', 'hash Debug of generated name'),
    NAME: ('10fresh_name17h', 'generate timestamp and random word name'),
}
GOT = {
    **reg['GOT'],
    0x64e11d8: (SUFFIX, '12fresh_suffix17h'),
    0x64e0978: (NAME, '10fresh_name17h'),
    0x64e0a98: (0x1689420, '3impyNtB9_7Display3fmt'),
    0x64e0980: (0x5bba800, 'rand_chacha4guts11refill_wide'),
    0x64e0988: (0x5bb9850, '19reseed_and_generate'),
    0x64e0990: (0x1629690, 'clock7utc_now'),
    0x64e0998: (0x156d7f0, 'NaiveDateTime$u20$as$u20$core..fmt..Display'),
    0x64e0270: (0x1688a20, '3impmNtB9_7Display3fmt'),
    0x64e09a0: (0x5bb99c0, 'alloc2rc15Rc'),
    0x64e09a8: (0x5c9d1c0, 'panic_access_error'),
}
DIRECT = {
    0x15ebba0: (2, '$RF$T$u20$as$u20$core..fmt..Display'),
    0x155c6e0: (2, '7Display3fmt'),
    0x155c700: (2, '5Debug3fmt'),
    0x15709f0: (4, 'sip..Hasher'),
    0x153a130: (4, '6insert17h'),
    0x5bb9340: (4, 'get_or_init_slow'),
}
TEXT = {
    0x440f12: reg['TEXT'][0x440f12], 0x439955: b'\xc0\x01_\xc0\0',
    0x4315c3: b' SingletonSet could not register \xc0\x02::\xc0\0',
    0x43b857: b'\xc0\0',
    0x456a60: b' '*16, 0x454290: b'_'*16,
    0x456360: b' '*8+bytes(8), 0x453360: b'_'*8+bytes(8),
}
LOCATIONS = {
    0x64bd6e0: (('library/std/src/thread/local.rs', 479, 25), ['src/thread/local.rs', 479, 25]),
    0x63fe420: (('base/src/singleton_set.rs', 34, 13), ['src/registration/token.rs', 49, 9]),
}
TLS = {18: 8, 41: 0, 810: 0}


def objects(directory):
    index, symbols = {}, {}
    parts = ('external.', 'generator.', 'park.', 'clock.', 'rand-', 'rand_chacha-',
             'chrono-', 'parking_lot-', 'alloc-', 'core-')
    for path in sorted(directory.glob('park.*.rcgu.o')):
        if not path.name.startswith(tuple('park.'+x for x in parts)):
            continue
        obj = Build(path.read_bytes())
        for (n, sec, v), (_, info, _, _, _, size) in zip(
                obj.symbols, struct.iter_unpack('<IBBHQQ', obj.data['.symtab']), strict=True):
            if n and sec:
                symbols[n] = obj, sec, v, size
                if info & 15 == 2 and not v and sec.startswith('.text.') and size == len(obj.data[sec]):
                    index[n] = obj, sec
    return index, symbols


EXPECTED_CLOCK_RS_EXACT = ['#[inline(never)]', 'pub fn utc_now() -> chrono::NaiveDateTime {', '    chrono::Utc::now().naive_utc()', '}']

def clock_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CLOCK_RS_EXACT else 'clock.rs'

EXPECTED_GENERATOR_RS_EXACT = ['#[cfg(not(split))]', 'use crate::clock;', 'use rand::RngCore;', '', '#[inline(never)]', 'pub fn fresh_name() -> String {', '    let mut rng = rand::thread_rng();', '    let word = rng.next_u32();', '    // Edition 2021 releases a named string before the RNG handle.', '    let name = format!("{}_{word}", clock::utc_now());', '    name.replace(\' \', "_")', '}']

def generator_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_GENERATOR_RS_EXACT else 'generator.rs'


def verify(im, index, symbols):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if clock_rs_exact_mismatch(open(_exact_dir / 'clock.rs').read().splitlines()):
        raise AssertionError('clock.rs exact mismatch')
    if generator_rs_exact_mismatch(open(_exact_dir / 'generator.rs').read().splitlines()):
        raise AssertionError('generator.rs exact mismatch')
    roots, records, code = {}, [], bytearray()
    for a, (part, _) in METHODS.items():
        roots[a], = [n for n in index if part in n]
    exports = cal['source_data'](index)
    bss = im.named['.bss']
    for addr, length in ((LOCK, 32), (COUNTER, 8)):
        require(bss['type'] == 8 and bss['address'] <= addr <= bss['address']+bss['size']-length
                and not any(i in im.relative() for i in range(addr, addr+length, 8)), 'zero storage')
    require(im.named['.tbss']['size'] == 0x660, 'TLS layout')
    for a, (_, method) in METHODS.items():
        obj, sec = index[roots[a]]
        raw = obj.data[sec]
        _, end = im.exact_fde(a)
        target = read(im, a, end-a)
        fields, links = [], []
        for p, kind, d, (n, sc, v) in obj.operands(sec):
            dest, = struct.unpack_from('<i', target, p)
            if kind != 23:
                dest += a+p+4
            label = reg['symbol'](obj, n, sc)
            field = dict(offset=p, kind=kind, addend=d)
            fields.append(field)
            edge = dict(offset=p, destination=dest, symbol=label)
            links.append(edge)
            if kind == 23:
                _, section, start, size = symbols[label]
                require(a == NAME and 'thread14THREAD_RNG_KEY' in label and
                        (section, start, size) == ('.tbss.'+label, 0, 16)
                        and TLS.get(p) == d and dest == -0x4a8+d, 'random state')
                field['tls_offset'] = -0x4a8
                address = -0x4a8
            elif dest in (LOCK, LOCK+8, COUNTER):
                label = label.removeprefix(".bss.")
                _, section, start, size = symbols[label]
                address, length, part = ((COUNTER, 8, 'RESEEDING_RNG_FORK_COUNTER')
                                         if dest == COUNTER else (LOCK, 32, '5NAMES'))
                require(kind == 2 and section == '.bss.'+label and part in label
                        and (start, size) == (0, length) and dest == address+d+4, 'static field')
            elif kind == 2 and dest in TEXT:
                value = TEXT[dest]
                require(d == -4 and obj.data[sc][v:v+len(value)] == read(im, dest, len(value))
                        == value, 'literal')
                edge['literal'] = value.hex()
                continue
            elif kind == 2 and dest in LOCATIONS:
                if not sc:
                    obj_loc, sc, v, size = symbols[label]
                    require(size == 24, 'location extent')
                else:
                    obj_loc = obj
                site, source = LOCATIONS[dest]
                info = cal['location'](im, dest, obj_loc, sc, v, exports)
                require(d == -4 and im.location(dest, im.relative()) == site and
                        info['source'] == source, 'location')
                edge['location'] = info
                continue
            elif dest == 0x64df508:
                require((kind, d) == (9, -4) and label == cal['imported_data_symbol'](im, dest)
                        == 'memcpy', 'copy')
                continue
            elif dest == 0x63f0a50:
                require((kind, d) == (4, -4) and reg['bucket']['plt_import'](im, dest)
                        == label == '_Unwind_Resume', 'unwind')
                continue
            elif kind == 9:
                address, marker = GOT[dest]
                require(d == -4 and im.relative()[dest] == address and marker in label, 'GOT')
                edge['resolved'] = address
            else:
                address = dest
                expected, part = DIRECT[dest]
                require((kind, d) == (expected, -4) and part in label, 'direct edge')
            require(roots.setdefault(address, label) == label, 'inconsistent symbol')
        metrics = compare(raw, target, fields)
        require(metrics['relocation_qualified'], f'body {a:#x}')
        records.append(dict(method=method, dependency=None, start=a, end=end, symbol=roots[a],
                            source_offset=len(code), source_body_sha256=digest(raw),
                            target_body_sha256=digest(target), target_hex=target.hex(),
                            relocations=fields, comparison=metrics, bindings=links))
        code.extend(raw)
    require({f['offset']: f['addend'] for f in fields if f['kind'] == 23} == TLS, 'TLS sites')
    checks = []
    for addr in [*DIRECT, 0x5bb9850, 0x5bb99c0, 0x5bba800, 0x156d7f0]:
        row, body = cal['body_record'](im, addr, roots[addr], index)
        require(row['comparison'] and row['comparison']['relocation_qualified'], f'helper {addr:#x}')
        checks.append(dict(**row, source_hex=body.hex()))
    obj, sec = index[roots[0x1629690]]
    (p, kind, d, (utc, _, _)), = obj.operands(sec)
    require((p, kind, d) == (2, 9, -4) and obj.data[sec] == bytes.fromhex('ff2500000000')
            and 'utc3Utc3now' in utc, 'clock thunk')
    gap, body = cal['body_record'](im, 0x1629690, utc, index)
    return dict(target_sha256=SHA256, records=records, rechecked=checks,
                clock=dict(**gap, source_hex=body.hex(), thunk_hex=obj.data[sec].hex())), code


def controls(im, index, symbols, data):
    from copy import copy
    changed = copy(im)
    changed.blob = bytearray(im.blob)
    changed.relative_map = im.relative().copy()
    checks = [(a, 'body') for a in METHODS]
    checks.extend((a, 'literal') for a in TEXT)
    checks.extend([(0x63fe430, 'location'), (0x64bd6f0, 'location'), (RETRY+45, 'static field'),
                   (NAME+88, 'static field'), (SUFFIX+178, 'direct edge')])
    checks.extend((NAME+p, 'random state') for p in TLS)
    checks.extend((a, 'GOT') for a in GOT)
    for a, reason in checks:
        if reason == 'GOT':
            buf, off = changed.relative_map, a
        else:
            buf, off = changed.blob, im.offset(a)
        buf[off] ^= 1
        try:
            verify(changed, index, symbols)
        except (KeyError, ValueError) as exc:
            if isinstance(exc, KeyError):
                require(a in (RETRY+45, NAME+88, SUFFIX+178), f'unexpected destination {exc}')
            else:
                require(reason in str(exc), f'{a:#x} {exc}')
        else:
            raise ValueError(f'accepted mutation {a:#x}')
        finally:
            buf[off] ^= 1
    print(f'Rejected {len(checks)} target mutations including {len(GOT)} GOT redirects.')
    row, = [r for r in data['records'] if r['start'] == NAME]
    raw = index[row['symbol']][0].data[index[row['symbol']][1]]
    target = bytes.fromhex(row['target_hex'])
    for field in row['relocations']:
        if field['kind'] != 23:
            continue
        p = field['offset']

        def placed(body, linked, item):
            # S + A for a local-exec field, then every unmasked byte.
            value = struct.pack('<i', item['tls_offset']+item['addend'])
            others = [f for f in row['relocations'] if f['offset'] != p]
            return (body[p:p+4] == bytes(4) and
                    compare(body[:p]+value+body[p+4:], linked, others)['relocation_qualified'])

        require(placed(raw, target, field), 'local-exec placement')
        for body, linked, delta in [
                (raw, target, {'tls_offset': -0x4a0}), (raw, target, {'addend': field['addend']+1}),
                (raw[:p]+b'\1'+raw[p+1:], target, {}),
                (raw, target[:p-1]+bytes([target[p-1] ^ 1])+target[p:], {})]:
            require(not placed(body, linked, {**field, **delta}), f'accepted local-exec corruption at {p}')
    print('Rejected 12 local-exec offset, addend, placeholder and instruction mutations.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out', type=Path)
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    image = load_image()
    funcs, syms = objects(args.out)
    result, source = verify(image, funcs, syms)
    controls(image, funcs, syms, result)
    for fn, contents in [('records.json', json.dumps(result, indent=2)+'\n'),
                         ('rebuilt.hex', source.hex()+'\n')]:
        path = HERE / fn
        if args.save:
            path.write_text(contents)
        else:
            require(path.read_text() == contents, f'changed {fn}')
    for rec in result['records']:
        print(hex(rec['start']), rec['method'], rec['comparison']['raw_equal_bytes'],
              'raw equal of', rec['end']-rec['start'], 'bytes,', len(rec['bindings']), 'bindings')
    print(summarize([r['comparison'] for r in result['records']]))
    print(len(result['rechecked']), 'supporting matches. Clock thunk 6 bytes, Chrono 264/261.')
