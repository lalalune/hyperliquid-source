"""Node #115 map defaults for two timestamp-bearing layouts."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-occurrences/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

read, target, lock = base['read'], base['target'], base['lock']
import capstone
import math

# Entry, default, tree insertion, ring insertion, message and Location.
CASES = {
    0x2422570: (0x2db4460, 0x26d71c0, 0x24bb380, 0x5ee15f, 0x642faf0),
    0x4da6390: (0x4dcbc40, 0x51f4e90, 0x57e9380, 0x9171a2, 0x649cc08),
    0x3f18790: (0x3ccc2a0, 0x3707e20, 0x454db50, 0x7c624d, 0x647dc88),
}
CALLS = [
    (0x2c2cb40, 0x2c2ce83, 0x2c2ce8b, 0x2422570),
    (0x5569580, 0x5569b3f, 0x5569b47, 0x4da6390),
    (0x5569c10, 0x556a1cf, 0x556a1d7, 0x4da6390),
    (0x38b7320, 0x38b759c, 0x38b75a9, 0x3f18790),
]
RANGES = {
    0x2c2ce59: (0x2c2cf02, '6949a4511f9b0009b053295cb277c614a5d7c02956b85642264d1f477355e9d2'),
    0x5569b12: (0x5569bc0, 'a0dfd5ae276f956cce803f58fe7e165c28d7b33fcbed618738b0b503d0dc0303'),
    0x556a1a2: (0x556a250, 'dbaa5281b753405868db02546d206cca9c45890e83aaed5a916d3c54eb446f66'),
    0x38b7430: (0x38b745c, '954e04fb0568c832f5b74a08fe641a94c172d3cf0bfcab0dff26b772702f787d'),
    0x38b756d: (0x38b762b, 'e8fe1778813e85e0dcb6726f51aa7cce88a3586f6bc5475c4e259e7d58dff605'),
    0x38b77d4: (0x38b791f, 'bd106eea3765e092a96669dc33b1804fc17678aa7e763d3bb412b7be9beae8bd'),
}
SITES = {
    **RANGES,
    **{a: struct.pack('<d', x) for a,x in [
        (0x4593e8,10.), (0x4592b0,1.), (0x459010,math.inf), (0x458dc8,-1.),
        (0x458d50,1e9), (0x4593e0,0.1)]},
    0x7a0612: b'large ema relative diffmissing oracle or mid px',
    0x450180: struct.pack('<QQ', *([2**63-1]*2)),
    0x450170: struct.pack('<dd', 2.**52, 2.**84),
    0x451210: struct.pack('<II', 0x43300000, 0x45300000),
    **{v[3]: b'Out of bounds access' for v in CASES.values()},
}


def context(im):
    for a, expected in SITES.items():
        if a in RANGES:
            end, fingerprint = expected
            require(digest(read(im, a, end-a)) == fingerprint, f'site {a:#x}')
        else:
            require(read(im, a, len(expected)) == expected, f'site {a:#x}')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    traces = {}
    for parent, first, second, default in CALLS:
        decoded = {i.address: i for i in md.disasm(target(im, parent), parent)}
        for pc, dest in [(first, CASES[default][0]), (second, default)]:
            require(bytes(decoded[pc].bytes) == b'\xe8'+struct.pack('<i', dest-pc-5), 'call')
        for start, (end, _) in RANGES.items():
            if not parent <= start < im.exact_fde(parent)[1]:
                continue
            require(start in decoded and end in decoded, 'instruction boundary')
            traces[hex(start)] = [f'{a:#x} {i.mnemonic} {i.op_str}'.rstrip()
                                  for a, i in decoded.items() if start <= a < end]
    require(len(traces) == len(RANGES), 'missing range')
    require(im.relative()[0x64e0fc0] == 0x162a290 and im.relative()[0x64e0fd0] == 0x63f0210,
            'duration and FMA slots')
    return dict(calls=CALLS, capstone=capstone.__version__, traces=traces)


EXPECTED_VALIDATION_TXT_EXACT = ['Compiler replay c', '0x2422570 Entry::or_default for counted time 315/332 raw', '0x4da6390 Entry::or_default for counted time 314/332 raw', '0x3f18790 Entry::or_default for relative difference 318/337 raw', 'Checked 19 context changes, 3 opcodes, 15 redirects.', 'Compiler replay d', '0x2422570 Entry::or_default for counted time 315/332 raw', '0x4da6390 Entry::or_default for counted time 314/332 raw', '0x3f18790 Entry::or_default for relative difference 318/337 raw', 'Checked 19 context changes, 3 opcodes, 15 redirects.', '     Running tests/timed_entries.rs (work/foundation-wave20-integrated/test-liner/debug/deps/timed_entries-2f1ab908ebaf625c)', '', 'running 3 tests', 'test relative_difference_earlier_time_keeps_decay_and_saturates_count ... ok', 'test relative_difference_defaults_reset_only_above_the_period ... ok', 'test vacant_and_occupied_timestamp_rows_survive_both_representation_changes ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    sites = context(im)
    build = base['Build']((directory/'temporal.o').read_bytes())
    thin, _ = base['inputs'](directory)
    rows, rechecked, rebuilt = [], [], bytearray()

    def recheck(dest, symbol):
        unit, obj, _ = thin[symbol]
        src, fields = obj.functions[symbol]
        linked = target(im, dest)
        result = compare(src, linked, fields)
        require(unit == 'temporal' and result['relocation_qualified'], f'helper {dest:#x}')
        rechecked.append(dict(address=dest, symbol=symbol, source_offset=len(rebuilt),
                              source_body_sha256=digest(src), target_body_sha256=digest(linked),
                              relocations=fields, comparison=result))
        rebuilt.extend(src)

    for a, (entry, tree, ring, message, location) in CASES.items():
        linked = target(im, a)
        name, = [n for n, (s, _) in build.functions.items()
                 if '10or_default17h' in n and len(s) == len(linked)]
        code, fields = build.functions[name]
        result = compare(code, linked, fields)
        require(result['relocation_qualified'], 'map default')
        key, = [n for n, (unit, obj, _) in thin.items()
                if unit == 'temporal' and 'L1Map$LT' in n and '5entry17h' in n
                and len(obj.functions[n][0]) == len(target(im, entry))]
        recheck(entry, key)
        links = []
        toc = [(4, tree), (4, ring), (2, message), (2, location), (9, 0x64df770)]
        for op, expected in zip(build.operands('.text.'+name), toc, strict=True):
            pos, kind, add, (label, sec, ptr) = op
            dest = a + pos - add + struct.unpack_from('<i', linked, pos)[0]
            require(add == -4 and (kind, dest) == expected, 'operand')
            item = dict(offset=pos, destination=dest, symbol=label, addend=add)
            if kind == 4:
                child = label.removeprefix('.text.')
                require(('12insert_entry' if dest == tree else '10insert_mut') in child, 'method')
                recheck(dest, child)
                item['single_unit_size'] = len(build.functions[child][0])
                item['thin_size'] = len(target(im, dest))
            elif kind == 9:
                require('13expect_failed' in label and im.relative()[dest] == 0x1680bd0, 'expect')
                item['resolved'] = 0x1680bd0
            elif dest == message:
                require(build.data[sec][ptr:] == SITES[dest], 'message')
            else:
                loc = im.location(dest, im.relative())
                require(loc == ('base/src/l1_map/entry.rs', 64, 17), 'target location')
                (offset, typ, delta, (_, sub, val)), = build.operands(sec)
                _, length, line, col = struct.unpack('<QQII', build.data[sec][ptr:])
                path = build.data[sub][val+delta:val+delta+length].decode()
                require((offset, typ) == (0, 1) and path.endswith('node115-base/src/l1_map.rs'),
                        'rebuilt location')
                source = (HERE.parents[2]/'src/node115-base/src/l1_map.rs').read_text()
                require(source.splitlines()[line-1][col-1:].startswith('expect("Out of bounds access")'),
                        'rebuilt expectation')
                item.update(target_location=loc, source_location=['node115-base/src/l1_map.rs',line,col])
            links.append(item)
        role = 'relative difference' if a == 0x3f18790 else 'counted time'
        rows.append(dict(start=a, end=a+len(code), method=f'Entry::or_default for {role}',
                         dependency=None, symbol=name, source_offset=len(rebuilt),
                         thin_size=len(thin[name][1].functions[name][0]),
                         source_body_sha256=digest(code), target_body_sha256=digest(linked),
                         relocations=fields, comparison=result, bindings=links))
        rebuilt.extend(code)
    return dict(target_sha256=SHA256, records=rows, context=sites, rechecked=rechecked), rebuilt


def check_code(row, code, target):
    result = compare(code, target, row['relocations'])
    require(result['relocation_qualified'], 'opcode')
    for field, link in zip(row['relocations'], row['bindings'], strict=True):
        pos = field['offset']
        disp, = struct.unpack_from('<i', target, pos)
        dest = disp if field['kind'] == 22 else row['start'] + pos - link['addend'] + disp
        require(dest == link['destination'], 'redirect')


def controls(im, records, source):
    im.blob = bytearray(im.blob)
    for address in SITES:
        p = im.offset(address)
        im.blob[p] ^= 1
        try:
            context(im)
        except ValueError as exc:
            require(str(exc) == f'site {address:#x}', 'wrong context failure')
        else:
            raise ValueError('accepted context change')
        finally:
            im.blob[p] ^= 1
    count = 0
    for row in records:
        a = row['start']
        code = source[row['source_offset']:][:row['end']-a]
        target = bytearray(read(im, a, len(code)))
        check_code(row, code, target)
        target[0] ^= 1
        require(not compare(code, target, row['relocations'])['relocation_qualified'], 'opcode')
        target[0] ^= 1
        for field in row['relocations']:
            pos = field['offset']
            target[pos] ^= 1
            require(compare(code, target, row['relocations'])['relocation_qualified'], 'displacement mask')
            try:
                check_code(row, code, target)
            except ValueError as exc:
                require(str(exc) == 'redirect', 'unexpected failure')
            else:
                raise ValueError('accepted redirect')
            target[pos] ^= 1
            count += 1
    print(f'Checked {len(SITES)} context changes, {len(records)} opcodes, {count} redirects.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    image = load_image()
    doc, data = verify(image, args.directory)
    for record in doc['records']:
        metrics = record['comparison']
        print(f"{record['start']:#x} {record['method']} {metrics['raw_equal_bytes']}/{metrics['bytes']} raw")
    controls(image, doc['records'], data)
    for filename, content in [('records.json', json.dumps(doc, indent=2)+'\n'), ('rebuilt.hex', data.hex()+'\n')]:
        if args.save:
            (HERE / filename).write_text(content)
        else:
            require((HERE / filename).read_text() == content, f'changed {filename}')
