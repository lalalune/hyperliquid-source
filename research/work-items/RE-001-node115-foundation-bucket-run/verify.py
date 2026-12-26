"""Authenticate the #115 timed bucket runners, observer table and clock edges."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-blocking/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

Build, liner, read = base['Build'], base['liner'], base['read']

# Entry address, closure body (None when inlined), one caller, label.
RUNS = {
    0x2c7e0b0: (0x26d4660, 0x2d1d880, 0x2d1d80c, 'hyperliquidity_ensure_orders'),
    0x5617780: (0x51eaff0, 0x5185700, 0x518568c, 'hyperliquidity_ensure_orders'),
    0x5617ba0: (0x51eaff0, 0x51866a0, 0x518540c, 'hyperliquidity_ensure_orders'),
    0x422dbb0: (0x3704070, 0x3cea030, 0x2be5ce0, 'validator_l1_vote_tracker_prune_expired'),
    0x422cff0: (0x3704070, None, 0x4230891, 'gas_auction_restart'),
    0x5617370: (0x51eaff0, 0x59db990, 0x5a5de24, 'reset_counters'),
    0x5617fc0: (0x51eaff0, 0x59db700, 0x595ee07, 'reset_counters'),
    0x4780430: (0x4770930, None, 0x4770e9e, 'profiled_rw_lock_increment'),
}
TABLES = {
    0x644da58: (0x2c80fc0, 0x2c7bb90),
    0x64aa6d8: (0x56202f0, 0x56139b0),
    0x6484010: (0x4230b00, 0x42285d0),
    0x6497300: (0x47808a0, 0x4780350),
}
ROOTS = {
    **{a: ('BucketDecision3run', 'timed bucket '+label, None)
       for a, (_, _, _, label) in RUNS.items()},
    **{a: ('14or_insert_with', 'observer lookup', 'rust-alloc') for a in
       (0x26d4660, 0x3704070, 0x51eaff0, 0x4770930)},
    **{a: ('12insert_entry', 'observer insertion', 'rust-alloc') for a in
       (0x26dc960, 0x370b370, 0x51ef4f0)},
    **{a: ('16insert_recursing', 'observer node split', 'rust-alloc') for a in
       (0x34ee000, 0x475ce80, 0x1c82a20, 0x4c86690)},
    **{a: ('Observer$RP$', 'observer pair cleanup', 'rust-core') for a in
       (0x34aec80, 0x475ce50, 0x1c5fe40, 0x4c351a0)},
    **{a: ('39drop_in_place', 'observer cleanup', 'rust-core') for a in
       (0x34ac9d0, 0x36dc870, 0x475cbf0, 0x4770650, 0x1c5dce0, 0x26b1800)},
    **{a: ('Display$GT$3fmt17h5fb2d8d435716cf9', 'bucket name Display', 'rust-core') for a in
       (0x46dd7f0, 0x24a7c50, 0x5616320, 0x47735c0)},
    **{a: ('vtable.shim', 'observer Once shim', 'rust-core') for a, _ in TABLES.values()},
    **{a: ('15call_once_force', 'observer Once callback', 'rust-std') for _, a in TABLES.values()},
    0x14c4750: ('FnOnce9call_once', 'empty observer registry', 'rust-core'),
    0x5c842e0: ('Timespec3now', 'monotonic clock', 'rust-std'),
    0x5c84210: ('12sub_timespec', 'timespec subtraction', 'rust-std'),
}
OPEN = {
    **{a: '5probe4work' for a in (0x2d1d880, 0x5185700, 0x51866a0)},
    **{a: '5probe14reset_counters' for a in (0x59db990, 0x59db700)},
    0x3cea030: '5probe5three',
    **{a: 'DailyLiner' for a in (0x1c5f970, 0x26b5490, 0x34ae830, 0x36e0740, 0x475ccd0, 0x4770830)},
    0x4c331e0: 'guardenv..Observer',
    0x51c4410: 'guardenv..Observer',
    0x5c74b90: '2io5error5Error',
}
GOT = {
    0x64e0168: ('8guardenv3MAP', 0x64efc58),
    0x64df498: ('12handle_error', 0x141e264),
    0x64df9f0: ('4Once4call', 0x5c87d50),
    0x64e01f8: ('9lock_slow', 0x5bb59d0),
    0x64e0f38: ('11unlock_slow', 0x5bb5650),
    0x64e1010: ('8guardenv6record', 0x1547530),
    0x64e1020: ('8guardenv6create', 0x1548bb0),
    0x64df480: ('_rjem_malloc', 0x6355830),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64df4c0: ('16panic_in_cleanup', 0x1680cab),
    0x64df490: ('18handle_alloc_error', 0x141e251),
    0x64df570: ('16slice_index_fail', 0x16817e0),
    0x64df730: ('panicking5panic', 0x1680e60),
    0x64df830: ('option13unwrap_failed', 0x1680c10),
    0x64dffd0: ('panic_poisoned', 0x5c9d1a0),
    0x64df720: ('Formatter3pad', 0x167fa70),
    0x64df770: ('13expect_failed', 0x1680bd0),
    0x64df6a0: ('result13unwrap_failed', 0x1680c30),
    0x64df6e8: ('12format_inner', 0x141e3a0),
}
IMPORTS = {0x64df568: 'memmove', 0x64df508: 'memcpy', 0x64dfb50: 'memcmp',
           0x64e1248: 'clock_gettime', 0x64dffc8: '__errno_location'}
SITES = {
    0x2d1d7c9: '488d05d1928ffd',
    0x616aa1: '68797065726c69717569646974795f656e737572655f6f7264657273',
    0x5185649: '488d05399c79fb',
    0x91f289: '68797065726c69717569646974795f656e737572655f6f7264657273',
    0x51853c9: '488d05b99e79fb',
    0x2be5c80: '488d05ce76bbfd',
    0x79d355: '76616c696461746f725f6c315f766f74655f747261636b65725f7072756e655f65787069726564',
    0x4230841: '488d050aa458fc',
    0x7bac52: '6761735f61756374696f6e5f72657374617274',
    0x5a5ddf6: '488d0574a8edfa',
    0x938671: '72657365745f636f756e74657273',
    0x595edd7: '488d059398fdfa',
    0x4770e6e: '488d05db0507fc',
    0x7e1450: '70726f66696c65645f72775f6c6f636b5f696e6372656d656e74',
    0x2d1d7b7: '498b4c24284839c876054989442428',
    0x2d1d7de: '0f97442450660f6f05f55273fd',
    0x4770e5e: '488b4b104839c87604488943104839c8',
    0x4770e8f: '0f97442438488d7c2418488d742440',
    0x595edbf: '498b8c24680100004839c8760849898424680100004839c8',
    0x595edfa: '0f97442430488d7c24104889de',
    0x453530: '7b14ae47e17a843f9a9999999999a93f',
    0x452ae0: 'b81e85eb51b89e3f9a9999999999a93f',
    0x43bb25: '0d6275636b65745f67756172642fc000',
    0x1548d2b: '49895e284d897e3049895e38',
    0x1548d61: '49c746400000000049c7464808000000',
    0x1548da1: '498dbe98000000488d742428bab000000041ffd4',
    0x1548e30: '49c78638020000e8030000',
    0x1548dd2: 'f2410f118618020000',
    0x1547530: '554157415641554154534881ec38020000',
    0x3cea030: '554157415641554154534881ecb8020000',
    **{call: (b'\xe8' + struct.pack('<i', a-call-5)).hex()
       for a, (_, _, call, _) in RUNS.items()},
}


def context(im):
    for a, expected in SITES.items():
        require(read(im, a, len(expected)//2).hex() == expected, f'site {a:#x}')
    return {hex(a): raw for a, raw in SITES.items()}


def symbol(name):
    return name.removeprefix('.text.').split('.llvm.')[0]


def sources(directory):
    functions, symbols = [], {}
    for path in sorted(directory.glob('driver.*.rcgu.o')):
        b = Build(path.read_bytes())
        for (name, sec, val), (_, info, _, _, _, size) in zip(
                b.symbols, struct.iter_unpack('<IBBHQQ', b.data['.symtab']), strict=True):
            if sec and name:
                symbols[name] = b, sec, val
                if info & 15 == 2 and sec.startswith('.text.') and val == 0 and size == len(b.data[sec]):
                    functions.append((name, b, sec))
    return functions, symbols


def constant(im, dest, owner, sec, val, chosen):
    data = owner.data[sec]
    ops = list(owner.operands(sec))
    relative = im.relative()
    if dest in TABLES or dest == 0x64c3270:
        addresses = list(zip((24, 32), TABLES[dest])) if dest in TABLES else [(0, 0x5c74b90), (24, 0x5ca5610)]
        require(val == 0 and data == read(im, dest, addresses[-1][0]+8)
                and struct.unpack_from('<3Q', data) == (0, 8, 8), 'vtable header')
        methods = []
        for (p, k, d, (label, _, _)), (off, a) in zip(ops, addresses, strict=True):
            require((p, k, d) == (off, 1, 0) and relative[dest+p] == a, 'vtable slot')
            if a in chosen:
                require(symbol(label) == symbol(chosen[a][0]), 'Once method')
            else:
                require('2io5error' in label and ('drop_in_place' if p == 0 else 'Debug') in label,
                        'clock error method')
            methods.append(dict(offset=p, name=label, address=a))
        return dict(methods=methods)
    if not ops:
        widths = {0x459010: 8, 0x458d50: 8, 0x450170: 16, 0x451210: 16, 0x453aa0: 16,
                  0x43bb25: 16, 0x4585c0: 32}
        size = widths.get(dest, len(data)-val)
        require(sec.startswith('.rodata') and size > 0
                and data[val:val+size] == read(im, dest, size), f'constant {dest:#x}')
        return dict(literal=data[val:val+size].hex())
    require(val == 0, 'descriptor')
    if dest == 0x64c3350:
        (p, k, d, (_, section, ptr)), = ops
        require((p, k) == (0, 1) and data == read(im, dest, 24)
                and owner.data[section][ptr+d:ptr+d+17] == read(im, relative[dest], 17)
                == b'invalid timestamp', 'timestamp diagnostic')
        return dict(message='invalid timestamp')
    if im.location(dest, relative) == ('base/src/bucket_guard.rs', 118, 21):
        (p, k, d, (_, section, ptr)), = ops
        _, size, line, col = struct.unpack('<QQII', data)
        path = Path(owner.data[section][ptr+d:ptr+d+size].decode())
        require((p, k) == (0, 1) and path.resolve() == HERE.parents[2] /
                'src/node115-base/src/bucket_guard/timed.rs' and
                path.read_text().splitlines()[line-1][col-1:].startswith('record('), 'record site')
        return dict(source=[path.name, line, col])
    return base['check_data'](im, dest, owner, sec)


def bindings(im, a, b, sec, target, symbols, chosen, imports):
    result = []
    for p, k, d, (name, s, v) in b.operands(sec):
        require(d == -4, 'addend')
        dest = a+p+4+struct.unpack_from('<i', target, p)[0]
        item = dict(offset=p, destination=dest, symbol=name)
        if k == 9 and dest in IMPORTS:
            require(name == imports[dest] == IMPORTS[dest], 'import')
        elif k == 9:
            marker, resolved = GOT[dest]
            require(marker in name and im.relative()[dest] == resolved, f'GOT {dest:#x}')
            item['resolved'] = resolved
            if dest == 0x64e0168:
                owner, section, val = symbols[name]
                require(val == 0 and owner.data[section] == read(im, resolved, 40)
                        == struct.pack('<5Q', 0, 0, 0, 0, 3), 'empty cell')
                (off, kind, add, (init, _, _)), = owner.operands(section)
                require((off, kind, add) == (0, 1, 0) and im.relative()[resolved] == 0x14c4750
                        and symbol(init) == chosen[0x14c4750][0], 'initializer')
                item['initializer'] = init
        elif k == 4 and name == '_Unwind_Resume':
            require(liner['bucket']['plt_import'](im, dest) == name, 'unwind')
        elif k in (2, 4) and dest in chosen:
            if dest in (0x3704070, 0x51eaff0, 0x26d4660) and symbol(name) != chosen[dest][0]:
                # Multiple closure instantiations reach one target body. Independently
                # compare every alternate symbol before accepting this edge.
                obj, section, val = symbols[symbol(name)]
                ref, ref_sec = chosen[dest][1:]
                require(val == 0 and obj.data[section] == ref.data[ref_sec] and
                        list(obj.operands(section)) == list(ref.operands(ref_sec)), 'merged closure')
            else:
                require(symbol(name) == symbol(chosen[dest][0]), f'symbol {a:#x} -> {dest:#x} {name} vs {chosen[dest][0]}')
        elif k == 4 and dest in OPEN:
            require(OPEN[dest] in name, 'external body')
            item['external'] = True
        elif k == 2:
            owner = b
            if not s:
                owner, s, v = symbols[name]
            item.update(constant(im, dest, owner, s, v, chosen))
        else:
            raise ValueError(f'unbound {a:#x} -> {dest:#x}')
        result.append(item)
    if a in RUNS:
        entry, work, _, _ = RUNS[a]
        links = [op['destination'] for op in result]
        require(links.count(entry) == 1 and links.count(0x5c842e0) == 2 and
                links.count(0x64e1010) == 1 and
                (work is None or links[1] == work), 'runner calls')
    return result


EXPECTED_GUARDENV_EXACT = ['//! Comparison layout for the two external observer calls. Opaque fields only fix offsets.', '#![forbid(unsafe_code)]', 'use parking_lot::Mutex;', 'use std::{collections::BTreeMap, sync::LazyLock};', '#[repr(C)]', 'pub struct Data {', '    pub secondary: Option<f64>,', '    pub state: [u64; 3],', '    pub name: String,', '    pub q: std::collections::VecDeque<f64>,', '    pub r: Vec<f64>,', '    pub counts: [u64; 2],', '    pub sum: f64,', '    pub maximum: f64,', '    pub first: Option<node115_base::daily_liner::DailyLiner>,', '    pub second: Option<node115_base::daily_liner::DailyLiner>,', '    pub other: [u64; 8],', '}', '#[repr(C)]', 'pub struct Observer {', '    pub data: Data,', '    pub limit: u64,', '    pub tail: [u64; 4],', '}', 'pub static MAP: LazyLock<Mutex<BTreeMap<String, Observer>>> =', '    LazyLock::new(|| Mutex::new(BTreeMap::new()));', '#[inline(never)]', 'pub fn create(mode: u32, a: f64, name: &str) -> Observer {', '    std::hint::black_box((mode, a, name));', '    std::hint::black_box(Observer {', '        data: Data {', '            secondary: None,', '            state: [0; 3],', '            name: name.to_owned(),', '            q: Default::default(),', '            r: Default::default(),', '            counts: [0; 2],', '            sum: 0.0,', '            maximum: 0.0,', '            first: None,', '            second: None,', '            other: [0; 8],', '        },', '        limit: 1000,', '        tail: [0; 4],', '    })', '}', '#[track_caller]', '#[inline(never)]', 'pub fn record(observer: &mut Observer, n: u64, time: f64) {', '    std::hint::black_box((observer, n, time, std::panic::Location::caller()));', '}', '', 'const _: () = assert!(std::mem::size_of::<Observer>() == 608);', 'const _: () = {', '    assert!(std::mem::offset_of!(Observer, limit) == 0x238);', '    assert!(std::mem::offset_of!(Data, name) == 0x28);', '    assert!(std::mem::offset_of!(Data, q) == 0x40);', '    assert!(std::mem::offset_of!(Data, r) == 0x60);', '    assert!(std::mem::offset_of!(Data, first) == 0x98);', '    assert!(std::mem::offset_of!(Data, second) == 0x148);', '};']

def guardenv_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_GUARDENV_EXACT else 'guardenv.rs'

EXPECTED_PROBE_EXACT = ['//! Preserve the five observed callback shapes. The opaque work calls have no body credit.', '#![forbid(unsafe_code)]', 'use guardenv::{MAP, Observer, create, record};', '#[global_allocator]', 'static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', '#[path = "../../../src/node115-base/src/bucket_guard/timed.rs"]', 'mod timed;', 'use timed::{BucketDecision, BucketObserver};', 'impl BucketObserver for Observer {', '    #[inline(always)]', '    fn create(threshold: f64, name: &str) -> Self {', '        create(0, threshold, name)', '    }', '    #[inline(always)]', '    fn configure(mut self, secondary: f64, limit: u64) -> Self {', '        self.data.secondary = Some(secondary);', '        Self {', '            data: self.data,', '            tail: self.tail,', '            limit,', '        }', '    }', '    #[inline(always)]', '    fn record(&mut self, count: u64, seconds: f64) {', '        record(self, count, seconds);', '    }', '}', '#[inline(never)]', 'fn work(a: u64, b: u64, c: u64, d: u64) {', '    std::hint::black_box((a, b, c, d));', '}', '#[inline(never)]', 'fn three(a: u64, b: u64, c: u64) {', '    std::hint::black_box((a, b, c));', '}', '#[inline(never)]', 'fn reset_counters(a: &mut [u64; 50]) {', '    std::hint::black_box(a);', '}', 'pub fn wrap(guard: BucketDecision, a: u64, b: u64, c: u64, d: u64) -> bool {', '    guard.run(move || work(a, b, c, d), || MAP.lock())', '}', 'pub fn prune(guard: BucketDecision, a: u64, b: u64, c: u64) -> bool {', '    guard.run(move || three(a, b, c), || MAP.lock())', '}', 'pub fn counters(guard: BucketDecision, a: &mut [u64; 50]) -> bool {', '    guard.run(move || reset_counters(a), || MAP.lock())', '}', 'pub fn reset(guard: BucketDecision, p: &mut &mut [u64; 4]) -> bool {', '    guard.run(move || p[3] = 0, || MAP.lock())', '}', 'pub fn fallback(', '    guard: BucketDecision,', '    out: &mut u64,', '    pending: &mut Option<u64>,', '    factor: &u64,', '    default: &u64,', ') -> bool {', '    guard.run(', '        move || {', '            *out = if let Some(value) = *pending {', '                let Some(product) = value.checked_mul(*factor) else {', '                    *pending = None;', '                    return;', '                };', '                product', '            } else {', '                *default', '            };', '            *pending = None;', '        },', '        || MAP.lock(),', '    )', '}', 'pub fn retain() {', '    #[cfg(not(single))]', '    {', '        std::hint::black_box(wrap as *const ());', '        std::hint::black_box(prune as *const ());', '        std::hint::black_box(counters as *const ());', '        std::hint::black_box(fallback as *const ());', '    }', '    std::hint::black_box(reset as *const ());', '}']

def probe_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_PROBE_EXACT else 'probe.rs'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if guardenv_exact_mismatch(open(_exact_dir / 'guardenv.rs').read().splitlines()):
        raise AssertionError('guardenv.rs exact mismatch')
    if probe_exact_mismatch(open(_exact_dir / 'probe.rs').read().splitlines()):
        raise AssertionError('probe.rs exact mismatch')
    observed = context(im)
    builds = {key: sources(directory / key) for key in ('standard', 'single')}
    imports = liner['imports'](im)
    chosen, rows, code = {}, {}, bytearray()
    for a, (marker, method, dep) in ROOTS.items():
        variant = 'single' if a == 0x4770930 else 'standard'
        functions, _ = builds[variant]
        end = im.exact_fde(a)[1]
        target = read(im, a, end-a)
        candidates = []
        for n, b, sec in functions:
            if marker not in n or len(b.data[sec]) != len(target):
                continue
            fields = [dict(offset=p, kind=k, addend=d) for p, k, d, _ in b.operands(sec)]
            metrics = compare(b.data[sec], target, fields)
            if metrics['relocation_qualified']:
                candidates.append((n, b, sec, fields, metrics))
        require(candidates, f'body {a:#x}')
        name, b, sec, fields, metrics = candidates[0]
        chosen[a] = name, b, sec
        body = b.data[sec]
        rows[a] = dict(start=a, end=end, variant=variant, method=method, dependency=dep, symbol=name,
                       target_body_sha256=digest(target), source_body_sha256=digest(body),
                       source_offset=len(code), comparison=metrics, relocations=fields)
        code.extend(body)
        print(f'{a:#x} {method} {metrics["raw_equal_bytes"]}/{end-a} raw')
    for a, (_, b, sec) in chosen.items():
        symbols = builds[rows[a]['variant']][1]
        rows[a]['bindings'] = bindings(im, a, b, sec, read(im, a, rows[a]['end']-a),
                                       symbols, chosen, imports)
    controls(im, list(rows.values()), code)
    registry = json.loads((HERE.parents[1] / "byte-windows.json").read_bytes())
    old = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"
           and w["evidence"] != str((HERE / "records.json").relative_to(HERE.parents[2]))}
    records, rechecked = [], []
    for addr, row in sorted(rows.items()):
        if addr in old:
            require(old[addr]["end"] == row["end"] and old[addr]["target_body_sha256"]
                    == row["target_body_sha256"], "existing interval")
            rechecked.append(dict(row, prior_id=old[addr]["id"]))
        else:
            records.append(row)
    print(f"{len(records)} new, {len(rechecked)} rechecked, {len(code)} bytes total.")
    return dict(target_sha256=SHA256, records=records, rechecked=rechecked, context=observed), code


def check_code(row, code, target):
    result = compare(code, target, row['relocations'])
    require(result['relocation_qualified'], 'opcode')
    for field, link in zip(row['relocations'], row['bindings'], strict=True):
        pos = field['offset']
        disp, = struct.unpack_from('<i', target, pos)
        dest = disp if field['kind'] == 22 else row['start'] + pos + 4 + disp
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
    print(f"Rejected {len(SITES)} site changes, {len(records)} opcodes and {count} redirects.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    doc, code = verify(load_image(), args.directory)
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
