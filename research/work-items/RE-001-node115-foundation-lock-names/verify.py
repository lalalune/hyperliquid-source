"""Node #115 lock name lookup, format, release and edge key hashing."""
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
    0x1551df0: ('LockIdentity', 'lock identity Debug', None),
    0x15516f0: ('LockId$u20$as$u20$core..ops..drop', 'lock name and pair release', None),
    0x15c07e0: ('8hash_one', 'hash ordered identity pair', 'rust-core'),
    0x154d220: ('FnOnce9call_once', 'empty lock table initializer', 'rust-core'),
    0x154d100: ('vtable.shim', 'lock table Once shim', 'rust-core'),
    0x1543e40: ('15call_once_force', 'lock table Once callback', 'rust-std'),
    0x15433a0: ('6StringNt', 'lock name String Display', 'rust-alloc'),
}
SITES = {
    0x154b49e: 'e83d530700', 0x154b68b: 'e850510700', 0x154ba89: 'e8524d0700',
    0x154cccf: 'ff15b343f904', 0x154c71d: 'f0480fc1053237fb04', 0x154c741: '8b05113afa04',
    0x447b71: b'\x10bad lock_id_ref \xc0\x01\n\0'.hex(),
    0x435662: b'\x08unknown(\xc0\x01)\0'.hex(),
    0x4336a3: b'\x03Id(\xc0\x02, \xc0\x02, \xc0\x01)\0'.hex(),
}
GOT = {
    **base['GOT'],
    0x64e0fd8: ('16lock_shared_slow', 0x5bb1a60),
    0x64e0fe8: ('18unlock_shared_slow', 0x5bb2110),
    0x64e0ff0: ('19lock_exclusive_slow', 0x5bb2440),
    0x64e1000: ('21unlock_exclusive_slow', 0x5bb35f0),
    0x64e0a98: ('7Display3fmt', 0x1689420),
    0x64df4b8: ('7__eprint', 0x5c9b900),
    0x64df6e8: ('12format_inner', 0x141e3a0),
    0x64df480: ('_rjem_malloc', 0x6355830),
    0x64df498: ('12handle_error', 0x141e264),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64df720: ('9Formatter3pad', 0x167fa70),
}


def context(im):
    for address, value in SITES.items():
        require(read(im, address, len(value)//2).hex() == value, f'site {address:#x}')
    require(im.relative()[0x64e1088] == 0x15516f0, 'constructor cleanup')
    return {hex(a): v for a, v in SITES.items()}


def choose(im, functions):
    chosen = {}
    for addr, (marker, _, _) in METHODS.items():
        linked = target(im, addr)
        names = [name for name, (unit, build, sec) in functions.items()
                 if unit == ('driver' if addr == 0x15c07e0 else 'rate') and marker in name and len(build.data[sec]) == len(linked)
                 and compare(build.data[sec], linked, build.functions[name][1])['relocation_qualified']]
        require(len(names) == 1, f'candidates {addr:#x}: {names}')
        chosen[addr] = names[0]
    _, build, section = functions[chosen[0x1551df0]]
    for addr, pos, marker in [(0x15eba90, 1008, 'Display'), (0x1500880, 1033, 'Debug')]:
        name, = [label.removeprefix('.text.') for off,_,_,(label,_,_) in build.operands(section) if off == pos]
        _, child, _ = functions[name]
        code, fields = child.functions[name]
        require(marker in name and compare(code, target(im, addr), fields)['relocation_qualified'],
                'supporting formatter')
        chosen[addr] = name
    return chosen


def data_binding(im, dest, label, b, sec, ptr, chosen):
    raw = b.data[sec][ptr:]
    if dest in SITES:
        expected = bytes.fromhex(SITES[dest])
        require(raw.startswith(expected), 'format string')
        return dict(literal=expected.hex())
    fields = list(b.operands(sec))
    if dest in (0x63fdb88, 0x63fdae8):
        require(raw == read(im, dest, 40) == struct.pack('<5Q',0,8,8,0,0), 'vtable')
        methods = [0x154d100, 0x1543e40]
        for i, ((pos,kind,add,(name,_,_)), addr) in enumerate(zip(fields,methods,strict=True)):
            require((pos,kind,add) == (24+8*i,1,0) and im.relative()[dest+pos] == addr
                    and name.removeprefix('.text.') == chosen[addr], 'Once method')
        return dict(methods=methods)
    (off,kind,add,(name,sub,val)), = fields
    require((off,kind) == (0,1), 'pointer')
    if dest in (0x64f0130,0x64f0160):
        key = 'NAMES' if dest == 0x64f0130 else 'ORDER'
        require(key in label and raw == read(im, dest,48) == bytes(40)+struct.pack('<Q',3), 'lock table')
        require(name.removeprefix('.text.') == chosen[0x154d220] and add == 0
                and im.relative()[dest] == 0x154d220, 'initial table state')
        return dict(cell=key, initializer=0x154d220)
    if dest == 0x63fdc98:
        require(raw == read(im,dest,32) == bytes(32), 'empty table')
        require(read(im,im.relative()[dest],16) == b.data[sub][val+add:val+add+16] == b'\xff'*16,
                'empty group')
        return dict(empty_group=im.relative()[dest])
    _, size, line, col = struct.unpack('<QQII', raw)
    filename = b.data[sub][val+add:val+add+size].decode()
    loc = im.location(dest, im.relative())
    require(dest in (0x63fdad0,0x63fdbd8) and loc == ('library/std/src/sync/once.rs',line,col)
            and filename.endswith(loc[0]), 'Once source location')
    return dict(location=loc)


def bindings(im, addr, chosen, objs, imports):
    functions, symbols = objs
    _, b, section = functions[chosen[addr]]
    linked = target(im, addr)
    links = []
    for pos,kind,add,(label,sec,ptr) in b.operands(section):
        dest = addr+pos-add+struct.unpack_from('<i',linked,pos)[0]
        item = dict(offset=pos,destination=dest,symbol=label,addend=add)
        if kind == 9 and label in ('memcpy','bcmp'):
            require(imports[dest] == label, 'import')
        elif kind == 9:
            marker, resolved = GOT[dest]
            require(marker in label and im.relative()[dest] == resolved, 'GOT target')
            item['resolved'] = resolved
        elif kind == 4 and label == '_Unwind_Resume':
            require(lock['liner']['bucket']['plt_import'](im,dest) == label, 'unwind')
        elif dest in chosen:
            require(kind in (2,4) and label.removeprefix('.text.') == chosen[dest], 'direct handler')
        else:
            require(kind == 2, 'data kind')
            owner, sec, ptr = (b,sec,ptr) if sec else symbols[label]
            item.update(data_binding(im,dest,label,owner,sec,ptr,chosen))
        links.append(item)
    return links


EXPECTED_LIB_EXACT = ['#![forbid(unsafe_code)]', '#![allow(dead_code)]', '', '#[path = "../../../src/node115-base/src/limited_display.rs"]', 'mod limited_display;', 'mod lock_id;', '', 'mod occurrences {', '    use super::lock_id::CodeLocation;', '    use parking_lot::{Mutex, MutexGuard};', '    use rustc_hash::FxHashMap;', '    use std::sync::LazyLock;', '    use std::time::Instant;', '', '    type Table = FxHashMap<CodeLocation, (Instant, u64)>;', '    static COUNTERS: LazyLock<Mutex<Table>> = LazyLock::new(|| Mutex::new(Table::default()));', "    fn counters() -> MutexGuard<'static, Table> {", '        COUNTERS.lock()', '    }', '', '    include!("../../../src/node115-base/src/occurrences/count.rs");', '', '    pub fn retain() {', '        use std::hint::black_box;', '        black_box(Table::try_reserve as *const ());', '        black_box(occurrence as *const ());', '        black_box(Table::entry as *const ());', '        black_box(', "            std::ops::Deref::deref as fn(&'static LazyLock<Mutex<Table>>) -> &'static Mutex<Table>,", '        );', '    }', '}', '', '#[global_allocator]', 'static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', '', 'pub fn retain() {', '    use limited_display::LimitedDisplay;', '    use lock_id::LockLocation;', '    use lock_id::{LockId, LockOrderingViolation};', '    use std::fmt::Debug;', '    use std::hint::black_box;', '    occurrences::retain();', '    type Id = lock_id::LockIdentity;', '    black_box(', '        <rustc_hash::FxBuildHasher as std::hash::BuildHasher>::hash_one::<&(Id, Id)> as *const (),', '    );', '    black_box(rustc_hash::FxHashMap::<Id, String>::try_reserve as *const ());', '    black_box(', '        rustc_hash::FxHashMap::<(Id, Id), lock_id::LockOrderWitness>::try_reserve as *const (),', '    );', '    black_box(LockId::new as *const ());', '    black_box(lock_id::observe as *const ());', '    black_box(std::mem::drop::<LockId> as *const ());', '    black_box(<lock_id::LockIdentity as Debug>::fmt as *const ());', '    black_box(<LimitedDisplay<&&LockId> as Debug>::fmt as *const ());', '    black_box(<LimitedDisplay<&Option<LockLocation>> as Debug>::fmt as *const ());', '    black_box(<LimitedDisplay<&Vec<LockLocation>> as Debug>::fmt as *const ());', '    black_box(<LimitedDisplay<&Vec<LockOrderingViolation>> as Debug>::fmt as *const ());', '    black_box(<&Vec<LockLocation> as Debug>::fmt as *const ());', '    black_box(<&Vec<LockOrderingViolation> as Debug>::fmt as *const ());', '    black_box(LockId::with_tracking::<()> as fn(&LockId, fn(bool, &[LockOrderingViolation])));', '}']

def lib_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_LIB_EXACT else 'lib.rs'

EXPECTED_VALIDATION_EXACT = ['Compiler replay a', '0x1551df0 lock identity Debug 1213/1364 raw', '0x15516f0 lock name and pair release 1619/1790 raw', '0x15c07e0 hash ordered identity pair 679/679 raw', '0x154d220 empty lock table initializer 25/33 raw', '0x154d100 lock table Once shim 75/87 raw', '0x1543e40 lock table Once callback 75/87 raw', '0x15433a0 lock name String Display 16/20 raw', 'Checked 9 context changes, 7 opcodes, 90 redirects.', 'Compiler replay b', '0x1551df0 lock identity Debug 1213/1364 raw', '0x15516f0 lock name and pair release 1619/1790 raw', '0x15c07e0 hash ordered identity pair 679/679 raw', '0x154d220 empty lock table initializer 25/33 raw', '0x154d100 lock table Once shim 75/87 raw', '0x1543e40 lock table Once callback 75/87 raw', '0x15433a0 lock name String Display 16/20 raw', 'Checked 9 context changes, 7 opcodes, 90 redirects.', 'test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.14s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test identity_hash_starts_with_serial_despite_the_physical_layout ... ok', 'test stale_name_diagnostic_uses_the_missing_serial ... ok', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.15s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.30s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def validation_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if lib_exact_mismatch(open(_exact_dir / 'lib.rs').read().splitlines()):
        raise AssertionError('lib.rs exact mismatch')
    if validation_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    sites = context(im)
    objs = base['inputs'](directory)
    # A local String::fmt copy also occurs in the standard library.
    # Follow the exact section referenced by this codegen unit.
    for path in directory.glob('driver.rate.*.rcgu.o'):
        b = base['Build'](path.read_bytes())
        for name, section, _ in b.symbols:
            if section and name in b.functions:
                objs[0][name] = 'rate', b, section
    chosen = choose(im, objs[0])
    imports = lock['liner']['imports'](im)
    rows, rebuilt = [], bytearray()
    for a, (_, method, dep) in METHODS.items():
        name = chosen[a]
        _, build, section = objs[0][name]
        code, fields = build.functions[name]
        linked = target(im, a)
        metrics = compare(code, linked, fields)
        links = bindings(im, a, chosen, objs, imports)
        require(len(links) == len(fields), 'binding count')
        rows.append(dict(start=a, end=a+len(code), method=method, dependency=dep, symbol=name,
                         target_body_sha256=digest(linked), source_body_sha256=digest(code),
                         source_offset=len(rebuilt), relocations=fields, comparison=metrics, bindings=links))
        rebuilt.extend(code)
    return dict(target_sha256=SHA256, records=rows, context=sites,
                rechecked={hex(a):name for a,name in chosen.items() if a not in METHODS}), rebuilt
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
