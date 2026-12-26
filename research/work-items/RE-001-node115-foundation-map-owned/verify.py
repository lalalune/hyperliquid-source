"""Node #115 occupied replacement and cleanup of an owned value."""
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
METHODS = {
    0x24252e0: ('OccupiedEntry$LT$K$C$V$GT$6insert', 'occupied replacement with cleanup', None),
    0x2438380: ('owned..Group', 'shared pointer and batch drop', 'rust-core'),
    0x2439d30: ('owned..Batch', 'batch drop', 'rust-core'),
    0x5a8e7c0: ('9drop_slow17h', 'Arc slow drop', 'rust-alloc'),
}
PAYLOAD = 0x2309b80
SITES = {
    0x24252ef: '486b4e10584801c8480568010000',
    0x2425328: '486bc0784801c84883c020',
    0x24253b8: '4883c3104889dfe8bc2f0100',
    0x2309b8d: '488b0f4881e986000000',
    0x5ee15f: b'Out of bounds access'.hex(),
}
GOT = {
    0x64df770: ('13expect_failed', 0x1680bd0),
    0x64df4c0: ('16panic_in_cleanup', 0x1680cab),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64e4cb8: ('9drop_slow17h', 0x5a8e7c0),
}


def context(im):
    for address, value in SITES.items():
        require(read(im, address, len(value)//2).hex() == value, f'site {address:#x}')
    return {hex(a): v for a, v in SITES.items()}


def bindings(im, addr, chosen, build, section):
    linked = target(im, addr)
    links = []
    for pos, kind, add, (label, sec, ptr) in build.operands(section):
        dest = addr+pos-add+struct.unpack_from('<i', linked, pos)[0]
        item = dict(offset=pos, destination=dest, symbol=label, addend=add)
        require(add == -4, 'relative field')
        if kind == 9:
            marker, resolved = GOT[dest]
            require(marker in label and im.relative()[dest] == resolved, 'GOT target')
            if resolved in chosen:
                require(label == chosen[resolved], 'slow path')
            item['resolved'] = resolved
        elif kind == 4 and label == '_Unwind_Resume':
            require(lock['liner']['bucket']['plt_import'](im, dest) == label, 'unwind')
        elif kind == 4:
            require(label.removeprefix('.text.') == chosen[dest], 'direct drop')
        elif kind == 2 and dest == 0x5ee15f:
            require(build.data[sec][ptr:] == bytes.fromhex(SITES[dest]), 'expect message')
        else:
            require(kind == 2 and dest == 0x642faf0, 'location reference')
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
            item.update(target_location=loc, source_location=['node115-base/src/l1_map.rs', line, col])
        links.append(item)
    return links


EXPECTED_OWNED_EXACT = ['#![forbid(unsafe_code)]', '#![allow(dead_code)]', 'use node115_base::l1_map::OccupiedEntry;', 'use std::{hint::black_box, ptr::drop_in_place, sync::Arc};', '#[global_allocator]', 'static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', '', '#[repr(C)]', 'pub struct Value {', '    header: [u64; 2],', '    group: Group,', '}', 'pub struct Group {', '    shared: Arc<Vec<u8>>,', '    items: Batch,', '    tail: u64,', '}', 'struct Batch {', '    items: Vec<Item>,', '    tail: [u64; 4],', '}', '#[repr(C)]', 'pub struct Item {', '    header: [u64; 2],', '    payload: Payload,', '}', 'pub struct Payload {', '    rows: Vec<Payload>,', '    extra: [u64; 40],', '}', 'pub fn retain() {', '    black_box(OccupiedEntry::<[u64; 4], Value>::insert as *const ());', '    black_box(drop_in_place::<Group> as *const ());', '    black_box(drop_in_place::<Vec<Item>> as *const ());', '    black_box(drop_in_place::<Payload> as *const ());', '}']

def owned_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OWNED_EXACT else 'owned.rs'

EXPECTED_VALIDATION_EXACT = ['Compiler replay c', '0x24252e0 occupied replacement with cleanup 220/242 raw', '0x2438380 shared pointer and batch drop 176/210 raw', '0x2439d30 batch drop 170/194 raw', '0x5a8e7c0 Arc slow drop 51/57 raw', 'Checked 5 context changes, 4 opcodes, 23 redirects.', 'Compiler replay d', '0x24252e0 occupied replacement with cleanup 220/242 raw', '0x2438380 shared pointer and batch drop 176/210 raw', '0x2439d30 batch drop 170/194 raw', '0x5a8e7c0 Arc slow drop 51/57 raw', 'Checked 5 context changes, 4 opcodes, 23 redirects.', '     Running tests/map_replacement.rs (work/foundation-wave20-integrated/test-liner/debug/deps/map_replacement-db37b67e6031fcd1)', '', 'running 2 tests', 'test invalid_index_unwinds_only_the_incoming_owners ... ok', 'test replacement_transfers_old_owners_and_keeps_new_ones_in_map ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def validation_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if owned_exact_mismatch(open(_exact_dir / 'owned.rs').read().splitlines()):
        raise AssertionError('owned.rs exact mismatch')
    if validation_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    sites = context(im)
    functions, _ = base['inputs'](directory)
    chosen = {}
    for a, marker in [(a, m[0]) for a, m in METHODS.items()] + [(PAYLOAD, 'owned..Payload')]:
        name, = [n for n, (unit, _, _) in functions.items() if unit == 'bridge' and marker in n]
        chosen[a] = name

    rows, shared, rebuilt = [], [], bytearray()
    for a, (_, method, dep) in METHODS.items():
        name = chosen[a]
        _, build, section = functions[name]
        code, fields = build.functions[name]
        linked = target(im, a)
        metrics = compare(code, linked, fields)
        require(metrics['relocation_qualified'], method)
        links = bindings(im, a, chosen, build, section)
        require(len(links) == len(fields), 'binding count')
        row = dict(start=a, end=a+len(code), method=method, dependency=dep, symbol=name,
                   target_body_sha256=digest(linked), source_body_sha256=digest(code),
                   source_offset=len(rebuilt), relocations=fields, comparison=metrics, bindings=links)
        if a == 0x5a8e7c0:
            shared.append(dict(row, prior='node115-w2-thinlto-5a8e7c0'))
        else:
            rows.append(row)
        rebuilt.extend(code)

    name = chosen[PAYLOAD]
    code, fields = functions[name][1].functions[name]
    linked = target(im, PAYLOAD)
    require((len(code), len(linked)) == (194, 4242), 'payload extent')
    negative = dict(address=PAYLOAD, symbol=name, target_sha256=digest(linked), target_bytes=len(linked),
                    source_sha256=digest(code), source_bytes=len(code), source_offset=len(rebuilt),
                    relocations=fields)
    rebuilt.extend(code)
    return dict(target_sha256=SHA256, records=rows, context=sites, rechecked=shared,
                unmatched=negative), rebuilt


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
    for record in doc['records'] + doc['rechecked']:
        metrics = record['comparison']
        print(f"{record['start']:#x} {record['method']} {metrics['raw_equal_bytes']}/{metrics['bytes']} raw")
    controls(image, doc['records'] + doc['rechecked'], data)
    for filename, content in [('records.json', json.dumps(doc, indent=2)+'\n'), ('rebuilt.hex', data.hex()+'\n')]:
        if args.save:
            (HERE / filename).write_text(content)
        else:
            require((HERE / filename).read_text() == content, f'changed {filename}')
