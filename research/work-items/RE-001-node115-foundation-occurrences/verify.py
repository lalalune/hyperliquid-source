"""Node #115 occurrence counts and the bounded lock diagnostics that consume them."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
lock = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-lock-order/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

read = lock['read']
Build = lock['Build']
# The generic map is part of the Rust sysroot. Its hasher is rustc-hash 2.1.0.
METHODS = {
    0x1563d10: ('10occurrence17h', 'diagnostic occurrence', None),
    0x1554a90: ('11rustc_entry', 'hashbrown diagnostic entry', 'rust-std'),
    0x155bbf0: ('14reserve_rehash28_', 'hashbrown diagnostic rehash callback', 'rust-std'),
    0x1570bd0: ('FnOnce9call_once', 'counter table initializer', 'rust-core'),
    0x15687e0: ('vtable.shim', 'counter table Once shim', 'rust-core'),
    0x155fcc0: ('15call_once_force', 'counter table Once callback', 'rust-std'),
    0x1534090: ('core..fmt..Debug', 'held stack Debug', 'rust-core'),
    0x15344a0: ('core..fmt..Debug', 'lock violations Debug', 'rust-core'),
    0x15d4f40: ('core..fmt..Debug', 'optional lock row Debug', 'rust-core'),
}
PRIOR = {0x15440e0: 'LockLocation', 0x1544000: 'LockId', 0x15441c0: 'LockOrderingViolation'}
ADAPTERS = {0x14ce560: 0x1534090, 0x14ce7e0: 0x15344a0, 0x14ce4e0: 0x15d4f40, 0x14ce960: 0x1544000}
GOT = {
    0x64df520: ('overflow_panic3add', 0x1681da0),
    0x64df9f0: ('4Once4call', 0x5c87d50),
    0x64df830: ('13unwrap_failed', 0x1680c10),
    0x64dffd0: ('14panic_poisoned', 0x5c9d1a0),
    0x64df4c0: ('16panic_in_cleanup', 0x1680cab),
    0x64e0f38: ('11unlock_slow', 0x5bb5650),
    0x64e01f8: ('9lock_slow', 0x5bb59d0),
    0x64e1130: ('14reserve_rehash', 0x1558050),
    0x64dfa40: ('9DebugList5entry', 0x167e150),
    0x64df6f0: ('3fmt5write', 0x1680500),
}
TABLES = {
    0x63fe290: [(0x15687e0, 'vtable.shim'), (0x155fcc0, 'call_once_force')],
    0x63fe738: [(0x15440e0, 'Debug')],
    0x63fe798: [(0x15441c0, 'Debug')],
    0x63fa498: [(0x14cd3b0, '9write_str'), (0x14c3e40, '10write_char'), (0x14c3f60, '9write_fmt')],
    0x64078f8: [(0x1686bd0, '9write_str'), (0x1686b70, '10write_char'), (0x168aa10, '9write_fmt')],
}
LITERALS = {
    0x43b857: b'\xc0\0', 0x464cab: b'[...]', 0x46eadc: b'[', 0x46e84e: b']',
    0x459fb0: b'Some', 0x45a0c0: b'None', 0x46e7c4: b'(', 0x46e7c5: b'(\n',
    0x46e7c2: b',\n', 0x46e84d: b')', 0x450790: struct.pack('<Qq', 0, -1),
}


def inputs(directory):
    functions, symbols = {}, {}
    for path in sorted(directory.glob('driver.*.rcgu.o')):
        build = Build(path.read_bytes())
        for name, section, ptr in build.symbols:
            if not section:
                continue
            symbols[name] = build, section, ptr
            if name in build.functions:
                functions[name] = path.name.split('.')[1], build, section
    return functions, symbols


def target(im, a):
    return read(im, a, im.exact_fde(a)[1]-a)


def select(im, functions):
    chosen = {}
    for a in [*METHODS, *PRIOR]:
        source = 'driver' if a in PRIOR or a in (0x1534090, 0x15344a0, 0x15d4f40) else 'rate'
        part = METHODS[a][0] if a in METHODS else 'core..fmt..Debug'
        linked = target(im, a)
        matches = []
        for name, (unit, b, sec) in functions.items():
            if source != unit or part not in name or len(b.data[sec]) != len(linked):
                continue
            code, fields = b.functions[name]
            if compare(code, linked, fields)['relocation_qualified']:
                matches.append(name)
        # Two-field Debug derives share the same instructions. Check the actual type name.
        if a == 0x15440e0:
            matches = [n for n in matches if any(b'LockLocation' in b.data.get(dest, b'')
                       for _, b, sec in [functions[n]] for _,_,_,(_,dest,_) in b.operands(sec))]
        require(len(matches) == 1, f'candidates {a:#x}: {matches}')
        chosen[a] = matches[0]
    for a, child in ADAPTERS.items():
        name, = [n for n, (unit,b,sec) in functions.items()
                 if unit == 'driver' and 'LimitedDisplay' in n and 'Debug' in n
                 and any(p == 26 and label == chosen[child] for p,_,_,(label,_,_) in b.operands(sec))]
        chosen[a] = name
    return chosen


def data_binding(im, dest, build, section, ptr, chosen):
    raw = build.data[section][ptr:]
    if dest in LITERALS:
        expected = LITERALS[dest]
        require(raw.startswith(expected) and read(im, dest, len(expected)) == expected, 'literal')
        return dict(literal=expected.hex())
    fields = list(build.operands(section))
    if dest in TABLES:
        slots = TABLES[dest]
        require(len(fields) == len(slots) and len(raw) == 24 + 8*len(fields), 'vtable length')
        require(raw == read(im, dest, len(raw)), 'vtable bytes')
        for i, ((offset,kind,add,(label,_,_)), (address,marker)) in enumerate(zip(fields,slots)):
            require((offset,kind,add) == (24+i*8,1,0) and marker in label, f'vtable method {label}')
            require(im.relative()[dest+offset] == address and chosen.get(address,label) == label, 'table edge')
        return dict(methods=slots)
    (pos, kind, add, (label, sub, val)), = fields
    require((pos, kind) == (0, 1), 'absolute field')
    if dest == 0x64f01e0:
        require(label.removeprefix('.text.') == chosen[0x1570bd0] and im.relative()[dest] == 0x1570bd0 and add == 0, 'initializer')
        require(raw == read(im, dest, 48) == bytes(40)+struct.pack('<Q',3), 'uninitialized cell')
        return dict(initializer=0x1570bd0)
    if dest == 0x63fec90:
        require(raw == bytes(32) == read(im, dest,32), 'empty map')
        require(build.data[sub][val+add:val+add+16] == b'\xff'*16 == read(im, im.relative()[dest],16),
                'empty group')
        return dict(empty_group=im.relative()[dest])
    _, length, line, col = struct.unpack('<QQII',raw)
    filename = build.data[sub][val+add:val+add+length].decode()
    loc = im.location(dest, im.relative())
    if dest == 0x63fe558:
        require(loc == ('base/src/u.rs',163,17), 'overflow location')
        require(Path(filename).resolve() == HERE.parents[2]/'src/node115-base/src/occurrences/count.rs'
                and 'strict_add' in Path(filename).read_text().splitlines()[line-1], 'source overflow')
    else:
        require(dest in (0x63fe278,0x63fe330) and loc == ('library/std/src/sync/once.rs',line,col)
                and filename.endswith(loc[0]), 'Once location')
    return dict(location=loc, source=[filename,line,col])


def bindings(im, a, chosen, inputs, imports):
    functions, symbols = inputs
    _, build, section = functions[chosen[a]]
    linked = target(im, a)
    result = []
    for pos,kind,add,(label,sec,ptr) in build.operands(section):
        dest = a + pos - add + struct.unpack_from('<i', linked, pos)[0]
        item = dict(offset=pos, destination=dest, symbol=label, addend=add)
        if kind == 9 and label == 'bcmp':
            require(imports.get(dest) == 'bcmp', 'comparison')
        elif kind == 9:
            marker, value = GOT[dest]
            require(marker in label and im.relative()[dest] == value, 'GOT function')
            item['resolved'] = value
        elif kind == 4 and label == '_Unwind_Resume':
            require(lock['liner']['bucket']['plt_import'](im, dest) == label, 'unwind')
        elif kind == 4 and '12sub_timespec' in label:
            require(dest == 0x5c84210, 'clock difference')
        elif dest in chosen:
            require(kind in (2,4) and label == chosen[dest], 'linked function')
        else:
            require(kind == 2, 'data relocation')
            owner, sec, ptr = (build,sec,ptr) if sec else symbols[label]
            item.update(data_binding(im,dest,owner,sec,ptr,chosen))
        result.append(item)
    return result


# Linked caller records. Each slice starts with a file LEA and ends after
# branching on the returned Option tag.
SITES = {
    0x15d35af: '488d059d14e7fe488984241001000048c784241801000013000000c78424200100005f000000bf01000000e8010d6b04488dbc24100100004889c6ff15a0d4f0044883f8010f858a000000',
    0x15d37ba: '488d059212e7fe48898424c800000048c78424d000000013000000c78424d80000006d000000bf01000000e8f60a6b04488dbc24c80000004889c6ff1595d2f0044883f8010f85b3000000',
    0x156f4b7: '488d059555edfe488944242848c744243013000000c744243867000000bf01000000e8024e7104488d7c24284889c6ff15a415f7044883f8010f85a5000000',
    0x15580d8: '488d15113b0000488d742450b9300000004531c0e8ffacfeff',
    0x1563e3b: '4831ce31c04839ce0f97c0',
    0x1563e7c: '48817c2420100e0000720c4d8977e841895ff031d2eb0e498b57f84883faff0f84d500000048ffc2498957f8',
    0x444a53: b'base/src/lock_id.rs'.hex(),
}
for pc, addr in [(0x15d364d, 0x14ce7e0), (0x15d3863, 0x14ce960), (0x15d387c, 0x14ce560),
                 (0x156f544, 0x14ce960), (0x156f560, 0x14ce4e0)]:
    SITES[pc] = '488d05' + struct.pack('<i', addr-pc-7).hex()
for pc in (0x15d367e, 0x15d38ad, 0x156f595):
    SITES[pc] = 'ff15' + struct.pack('<i', 0x64df4b8-pc-6).hex()


def context(im):
    for address, value in SITES.items():
        require(read(im, address, len(value)//2).hex() == value, f'site {address:#x}')
    require(im.relative()[0x64e0a90] == 0x1563d10 and im.relative()[0x64df4b8] == 0x5c9b900,
            'caller GOT')
    return {hex(k): v for k,v in SITES.items()}


EXPECTED_CARGO_TOML_EXACT = ['[workspace]', '', '[package]', 'name = "rate-probe"', 'version = "0.1.0"', 'edition = "2024"', 'license = "MIT"', 'publish = false', '', '[lib]', 'path = "lib.rs"', '', '[dependencies]', 'rustc-hash = "=2.1.0"', 'parking_lot = "=0.12.3"', 'tikv-jemallocator = "=0.6.0"', '', '[profile.release]', 'overflow-checks = true', 'lto = "thin"']

def cargo_toml_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CARGO_TOML_EXACT else 'Cargo.toml'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if cargo_toml_exact_mismatch(open(_exact_dir / 'Cargo.toml').read().splitlines()):
        raise AssertionError('Cargo.toml exact mismatch')
    sites = context(im)
    objs = inputs(directory)
    chosen = select(im, objs[0])
    imports = lock['liner']['imports'](im)
    rows, rebuilt = [], bytearray()
    for a in [*METHODS, *ADAPTERS]:
        name = chosen[a]
        _, build, section = objs[0][name]
        code, fields = build.functions[name]
        linked = target(im, a)
        metrics = compare(code, linked, fields)
        require(metrics['relocation_qualified'], f'body {a:#x}')
        links = bindings(im, a, chosen, objs, imports)
        require(len(links) == len(fields), 'binding count')
        if a in ADAPTERS:
            method, dep = 'LimitedDisplay ' + (METHODS[ADAPTERS[a]][1] if ADAPTERS[a] in METHODS else 'LockId Debug'), None
        else:
            _, method, dep = METHODS[a]
        rows.append(dict(start=a, end=a+len(code), method=method, dependency=dep, symbol=name,
                         target_body_sha256=digest(linked), source_body_sha256=digest(code),
                         source_offset=len(rebuilt), relocations=fields, comparison=metrics, bindings=links))
        rebuilt.extend(code)
    return dict(target_sha256=SHA256, records=rows, context=sites,
                rechecked={hex(a): chosen[a] for a in PRIOR}), rebuilt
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
