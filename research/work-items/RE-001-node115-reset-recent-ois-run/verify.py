"""Match the timed bucket runner reset_recent_ois of node #115 (0x4229fe0).

Without arguments: replay bodies.bin and records.json against the target.
--build DIR runs build.sh in a new directory and requires the same result.
--write stores the result of --build and registers the window.
"""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, load_registry, require  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
INDEX, SHARD = ROOT / 'research/byte-windows.json', ROOT / 'research/byte-windows/foundation-reset-recent-ois-run.json'
START = 0x4229fe0
NAME, NAME_AT = b'reset_recent_ois', 0x453d80
CALLS = (0x2be608b, 0x54b09bb, 0x54bcffb)
NAME_LOADS = (0x2be6014, 0x54b0944, 0x54bcf84)
GOTPCREL = (9, 41, 42)
DESTINATIONS = {
    'Timespec::now': 0x5c842e0, 'Timespec::sub_timespec': 0x5c84210,
    'duration_from_seconds': 0x15ed960, 'NaiveTime::overflowing_add_signed': 0x162a9a0,
    'NaiveDate::add_days': 0x16290d0, 'NaiveDateTime::MAX': 0x4679d0,
    'IntoIter::dying_next': 0x3908620, 'or_insert_with': 0x3704070, 'record': 0x1547530,
    'MAP': 0x64efc58, 'Once::call': 0x5c87d50, 'RawMutex::lock_slow': 0x5bb59d0,
    'RawMutex::unlock_slow': 0x5bb5650, 'handle_error': 0x141e264, 'panic_in_cleanup': 0x1680cab,
    '_rjem_malloc': 0x6355830, '_rjem_sdallocx': 0x635de30, '_Unwind_Resume': 0x63f0a50,
    'memcpy': 'import memcpy', 'memcmp': 'import memcmp',
    'Once vtable': 0x6484010, 'LazyLock Location': 0x6484038, 'record Location': 0x64840b8,
}
PATTERNS = [
    (r'Timespec3now', 'Timespec::now'), (r'Timespec12sub_timespec', 'Timespec::sub_timespec'),
    (r'21duration_from_seconds', 'duration_from_seconds'),
    (r'22overflowing_add_signed', 'NaiveTime::overflowing_add_signed'), (r'8add_days', 'NaiveDate::add_days'),
    (r'10dying_next', 'IntoIter::dying_next'), (r'14or_insert_with', 'or_insert_with'),
    (r'8guardenv6record', 'record'), (r'8guardenv3MAP', 'MAP'), (r'4Once4call', 'Once::call'),
    (r'9lock_slow', 'RawMutex::lock_slow'), (r'11unlock_slow', 'RawMutex::unlock_slow'),
    (r'12handle_error', 'handle_error'), (r'16panic_in_cleanup', 'panic_in_cleanup'),
    (r'^_rjem_malloc$', '_rjem_malloc'), (r'^_rjem_sdallocx$', '_rjem_sdallocx'),
    (r'^_Unwind_Resume$', '_Unwind_Resume'), (r'^memcpy$', 'memcpy'), (r'^memcmp$', 'memcmp'),
]
CONSTANT = 'constant'


class Image:
    def __init__(self, data):
        require(digest(data) == SHA, 'wrong target')
        self.data, self.sections = data, [s for s in sections(data) if s['address'] and s['type'] != 8]
        self.ends = {r['start']: r['end'] for r in eh_frame_records(data)[1]}
        rela = self.part('.rela.dyn')
        self.relative = {at: addend for at, info, addend in struct.iter_unpack('<QQq', rela) if info == 8}
        dynsym, dynstr = self.part('.dynsym'), self.part('.dynstr')
        self.imports = {}
        for at, info, _ in struct.iter_unpack('<QQq', rela):
            if info & 0xffffffff == 6:
                name = struct.unpack_from('<I', dynsym, 24 * (info >> 32))[0]
                self.imports[at] = dynstr[name:dynstr.index(b'\0', name)].decode()

    def part(self, name):
        s = next(s for s in self.sections if s['name'] == name)
        return self.data[s['offset']:s['offset'] + s['size']]

    def at(self, address, size):
        s = next(s for s in self.sections if s['address'] <= address and address + size <= s['address'] + s['size'])
        start = s['offset'] + address - s['address']
        return self.data[start:start + size]

    def body(self, start):
        return self.at(start, self.ends[start] - start)

    def destination(self, start, field):
        at = start + field['offset']
        address = at - field['addend'] + struct.unpack('<i', self.at(at, 4))[0]
        if field['kind'] in GOTPCREL:
            return self.relative.get(address) or 'import ' + self.imports.get(address, '?')
        return address


def short(name, section, value):
    if name.startswith('.LCPI'):
        return CONSTANT
    if name.startswith('anon.') and section == 'UNDEF':
        return 'NaiveDateTime::MAX'
    match = re.search(r'\.data\.rel\.ro\.\.Lanon\.[0-9a-f]+\.(\d+)$', section) if not name else None
    if match:
        return {'0': 'Once vtable', '2': 'LazyLock Location', '5': 'record Location'}.get(match[1], section)
    return next((short for pattern, short in PATTERNS if re.search(pattern, name)), name)


def runner(path):
    """The BucketDecision::run body of the probe object whose work converts seconds to a duration."""
    data = path.read_bytes()
    table = sections(data)
    part = lambda s: data[s['offset']:s['offset'] + s['size']]
    named = {s['name']: s for s in table}
    strings = part(named['.strtab'])
    symbols = [(strings[n:strings.index(b'\0', n)].decode(), info & 15, shndx, value, size)
               for n, info, _, shndx, value, size in struct.iter_unpack('<IBBHQQ', part(named['.symtab']))]
    found = []
    for name, kind, shndx, value, size in symbols:
        if kind != 2 or not re.search(r'^_ZN5probe5timed14BucketDecision3run17h[0-9a-f]{16}E$', name):
            continue
        section, fields = table[shndx], []
        for at, info, addend in struct.iter_unpack('<QQq', part(named['.rela' + section['name']])):
            if not value <= at < value + size:
                continue
            sname, _, sshndx, svalue, _ = symbols[info >> 32]
            target = 'UNDEF' if sshndx == 0 else table[sshndx]['name']
            field = dict(offset=at - value, width=4, kind=info & 0xffffffff, addend=addend,
                         symbol=short(sname, target, svalue))
            if field['symbol'] == CONSTANT:
                width = 16 if target.endswith('cst16') else 8
                field['constant'] = part(table[sshndx])[svalue:svalue + width].hex()
            fields.append(field)
        if any(f['symbol'] == 'duration_from_seconds' for f in fields):
            found.append((part(section)[value:value + size], sorted(fields, key=lambda f: f['offset'])))
    require(len(found) <= 1, f'{path.name}: {len(found)} candidate runners')
    return found[0] if found else None


def build(target):
    require(not target.exists() or not any(target.iterdir()), f'{target} must be a new or empty directory')
    subprocess.run(['bash', str(HERE / 'build.sh'), str(target.resolve())], check=True, cwd=ROOT,
                   env=dict(os.environ, CARGO_INCREMENTAL='0'))
    found = [runner(p) for p in sorted((target / 'probe').glob('driver.probe.probe.*.rcgu.o.rcgu.o'))]
    found = [f for f in found if f]
    require(len(found) == 1, 'runner object')
    body, fields = found[0]
    record = dict(start=START, end=START + len(body), function='BucketDecision::run<reset_recent_ois>',
                  source_offset=0, source_length=len(body), source_body_sha256=digest(body), relocations=fields)
    return [record], body


def measure(image, stored, data):
    total, seen = dict(functions=0, bytes=0, raw_equal=0, relocations=0, constants=0), {}
    for record in stored:
        start, size = record['start'], record['end'] - record['start']
        require(image.ends.get(start) == record['end'], f'{start:#x} is not a whole function')
        body, target = data[record['source_offset']:][:size], image.body(start)
        require(digest(body) == record['source_body_sha256'], 'source body')
        require(compare(body, target, record['relocations'])['relocation_qualified'], f'{start:#x} differs')
        for field in record['relocations']:
            where = image.destination(start, field)
            if field['symbol'] == CONSTANT:
                value = bytes.fromhex(field['constant'])
                require(image.at(where, len(value)) == value, f"{start + field['offset']:#x} constant differs")
                total['constants'] += 1
                continue
            require(field['symbol'] in DESTINATIONS, f"unknown symbol {field['symbol']}")
            require(where == DESTINATIONS[field['symbol']],
                    f"{start + field['offset']:#x} does not lead to {field['symbol']}")
            seen[field['symbol']] = where
        total['functions'] += 1
        total['bytes'] += size
        total['raw_equal'] += sum(a == b for a, b in zip(body, target))
        total['relocations'] += len(record['relocations'])
    require(seen == DESTINATIONS and len(set(seen.values())) == len(seen), 'destinations')
    return total


def data_objects(image):
    """Contents behind the data destinations, compared as data rather than as code."""
    date, secs, frac = struct.unpack('<iII', image.at(DESTINATIONS['NaiveDateTime::MAX'], 12))
    require((date >> 13, (date >> 4) & 0x1ff, secs, frac) == (262142, 365, 86399, 999_999_999), 'NaiveDateTime::MAX')
    vtable = DESTINATIONS['Once vtable']
    require(image.at(vtable, 24) == bytes.fromhex('000000000000000008000000000000000800000000000000'), 'Once vtable')
    require((image.relative.get(vtable + 24), image.relative.get(vtable + 32)) == (0x4230b00, 0x42285d0), 'Once vtable')
    out = {}
    for name in ('LazyLock Location', 'record Location'):
        at = DESTINATIONS[name]
        size, line, column = struct.unpack('<QII', image.at(at + 8, 16))
        out[name] = (image.at(image.relative[at], size).decode(), line, column)
    return out


def callers(image):
    text = next(s for s in image.sections if s['name'] == '.text')
    body, sites = image.data[text['offset']:text['offset'] + text['size']], []
    for match in re.finditer(rb'(?=[\xe8\xe9])', body):
        at = match.start()
        if at + 5 <= len(body) and text['address'] + at + 5 + struct.unpack_from('<i', body, at + 1)[0] == START:
            sites.append(text['address'] + at)
    require(not [a for a, v in image.relative.items() if v == START], 'address taken')
    return sites


def name_loads(image):
    require(image.at(NAME_AT, len(NAME)) == NAME, 'guard name')
    loads = []
    for at in NAME_LOADS:
        code = image.at(at, 7)
        require(code[0] in (0x48, 0x4c) and code[1] == 0x8d, f'{at:#x} is not a lea')
        loads.append(at + 7 + struct.unpack('<i', code[3:7])[0] == NAME_AT)
    return loads


def register(image, stored):
    shard = json.loads(SHARD.read_text()) if SHARD.exists() else dict(schema_version=1, windows=[])
    shard['windows'] = [w for w in shard['windows'] if not w['source']['path'].startswith(REL + '/')]
    taken = [w for w in load_registry(ROOT)['windows']
             if w['target'] == 'node115' and not w['source']['path'].startswith(REL + '/')]
    for index, r in enumerate(stored):
        require(not any(w['start'] < r['end'] and r['start'] < w['end'] for w in taken), f"{r['start']:#x} is registered")
        shard['windows'].append(dict(
            id=f"node115-foundation-reset-recent-ois-run-{r['start']:x}",
            label=('foundation timed bucket reset_recent_ois: empty the 16-byte-row L1Map unless '
                   f"now > last + 60 s ({r['start']:#x})"),
            component='foundation',
            target='node115', start=r['start'], end=r['end'], target_body_sha256=digest(image.body(r['start'])),
            source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=r['source_offset'],
                        length=r['source_length'], body_sha256=r['source_body_sha256']),
            source_kind='first-party clean-room rebuild',
            boundary_basis='Complete #115 .eh_frame FDE and rustc 1.95.0 STT_FUNC, every relocation destination checked',
            evidence=f'{REL}/records.json',
            relocations=dict(path=f'{REL}/records.json', pointer=['records', index, 'relocations'])))
    SHARD.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False) + '\n')
    index = json.loads(INDEX.read_text())
    if SHARD.relative_to(ROOT).as_posix() not in index['shards']:
        index['shards'].append(SHARD.relative_to(ROOT).as_posix())
    for name in ('records.json', 'bodies.bin'):
        index['evidence_sha256'][f'{REL}/{name}'] = digest((HERE / name).read_bytes())
    INDEX.write_text(json.dumps(index, separators=(',', ':'), ensure_ascii=False) + '\n')


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 research/work-items/RE-001-node115-reset-recent-ois-run/verify.py --build $TMPDIR/rb2 --write   (fresh empty directory; compiler warnings and Compiling lines removed)', '    Finished `release` profile [optimized] target(s) in 1m 28s', '    Finished `release` profile [optimized] target(s) in 1m 29s', '{"functions": 1, "bytes": 1608, "raw_equal": 1445, "relocations": 41, "constants": 6}', 'direct calls 0x2be608b, 0x54b09bb, 0x54bcffb ; each caller loads reset_recent_ois from 0x453d80', "LazyLock Location ('/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs', 219, 20)", "record Location ('base/src/bucket_guard.rs', 118, 21)", 'registered 1', '', '$ python3 research/work-items/RE-001-node115-reset-recent-ois-run/verify.py', '{"functions": 1, "bytes": 1608, "raw_equal": 1445, "relocations": 41, "constants": 6}', 'direct calls 0x2be608b, 0x54b09bb, 0x54bcffb ; each caller loads reset_recent_ois from 0x453d80', "LazyLock Location ('/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs', 219, 20)", "record Location ('base/src/bucket_guard.rs', 118, 21)", '', '$ python3 tools/run_tests.py --only tests/test_reset_recent_ois_run_115.py', 'OK', '', 'Isolated unittest discovery: 1 files attempted; 0 failed.', '', 'Negative results, written down by hand from scratch builds of the same probe (not replayed by verify.py); size of the reset_recent_ois runner, node 1608 B:', '  if Sample(*now) <= Sample(*last) + 60.0 { reset }                  -> 1526 B (reads now first, drop of the tree is a call)', '  if Sample(*last) + 60.0 >= Sample(*now) { reset }                  -> 1475 B (drop of the tree is a call)', '  if Sample(*last) + 60.0 < Sample(*now) { return } + collect_ois     -> 1608 B, last compare spelled mov ecx,[rdx+8]; cmp [rax],ecx', '  if *now > (Sample(*last) + 60.0).0 / Sample(*now) > Sample(*last) + 60.0 -> 1641 B', '  if (Sample(*last) + 60.0).0 < *now { return } + collect_ois        -> 1608 B, equal outside relocations (stored)']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, metavar='DIR')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = Image(NODE.read_bytes())
    document, bodies = HERE / 'records.json', HERE / 'bodies.bin'
    if args.build:
        found, data = build(args.build)
        text = json.dumps(dict(target_sha256=SHA, records=found), indent=1) + '\n'
        if args.write:
            document.write_text(text)
            bodies.write_bytes(data)
        require(document.read_text() == text and bodies.read_bytes() == data, 'build differs from stored result')
    stored = json.loads(document.read_text())['records']
    print(json.dumps(measure(image, stored, bodies.read_bytes())))
    sites = callers(image)
    require(sorted(sites) == sorted(CALLS), 'callers')
    require(all(name_loads(image)), 'guard name loads')
    print('direct calls', ', '.join(f'{s:#x}' for s in sites), '; each caller loads', NAME.decode(), 'from', hex(NAME_AT))
    for name, value in data_objects(image).items():
        print(name, value)
    if args.write:
        register(image, stored)
        print('registered', len(stored))


if __name__ == '__main__':
    main()
