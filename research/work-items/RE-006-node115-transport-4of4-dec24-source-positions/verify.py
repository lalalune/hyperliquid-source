#!/usr/bin/env python3
"""Panic Locations of transport from matched functions at the source positions of #115: verify.py [--self-test] [--rebuild] [--write]

Without a compiler: each recorded function equals #115 outside its relocation fields, and each recorded Location is the one
that the same operand of #115 names. --rebuild compiles all programs twice and requires records.json. Nothing is linked or run.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
WI = HERE.parent
sys.path[:0] = [str(HERE), str(WI / 'RE-006-node115-transport-unwind-closure-dec24'), str(WI / 'RE-006-node115-transport-4of4-dec24-data-wave1')]
import closure  # noqa: E402
import data  # noqa: E402
import layout  # noqa: E402

require, uc, ROOT = closure.require, closure.uc, closure.ROOT
T = 'RE-006-node115-transport-4of4-dec24-'
POLLS = WI / 'RE-012-node115-tcp-write-polls/wire/src/lib.rs'
OURS = 'base/src/', 'net_utils/src/'
PC32 = 2

# Program: source text -> files of #115 with the matched items and the positions of their anchors. The positions are read
# from #115 and are inputs. That the function of #115 has a Location with this content at this operand is the result.
LU = [('async fn delay(', '\n\npub', '', '', [('async fn delay(seconds: f64) ', '{', 63, 46)]),
      ('fn wait(', 'async fn delay', '', '', [('-> impl Future<Output = ()> {\n    ', 'async', 74, 57), ('unsafe { ', 'start(Duration', 75, 5)])]
BLOCK = {'base/src/u.rs': [('#[inline(never)]\npub fn maybe_block_in_place', '#[inline(never)]\npub fn dispatch<', '', '',
                            [('else { ', 'block_in_place(', 531, 9)])]}
LAYOUT = {
    'lock': {**BLOCK, 'net_utils/src/rw_lock.rs': [('#[inline(never)]\npub fn dispatch<', '#[inline(never)]\npub fn dispatch_owned', '', '',
                                                    [('let site_ref = &site;\n            ', 'worker_scope(', 125, 37)])]},
    'owned': {**BLOCK, 'net_utils/src/rw_lock.rs': [('#[inline(never)]\npub fn dispatch_owned', 'pub trait Reply', '', '',
                                                     [('let site_ref = &site;\n            ', 'worker_scope(', 130, 37)])]},
    'write-polls': {
        'net_utils/src/tcp/tcp_stream.rs': [('    async fn write_chunk(', '    pub async fn write_timed(', 'impl Stream {\n', '}',
                                             [('chunk: &[u8]) -> Result<()> ', '{', 60, 82)])],
        'net_utils/src/tcp/write.rs': [('    pub async fn write_timed(', '}\n\n#[repr(C)]\npub struct Client', 'impl Stream {\n', '}',
                                        [('wait: ChunkTimeout) -> Result<()> ', '{', 15, 120), ('compress: bool) -> Result<()> ', '{', 34, 17),
                                         ('let operation = ', 'async {', 54, 13)])]},
    'lz4-poll': {'base/src/lu.rs': LU,
                 'net_utils/src/tcp/lz4_stats.rs': [('pub fn lz4(', None, '', '', [('Box::new(', 'async move', 80, 42)])]},
    'traffic-poll': {'base/src/lu.rs': LU,
                     'net_utils/src/tcp/traffic_recorder.rs': [('pub fn traffic(', None, '', '', [('Box::new(', 'async move', 64, 47)])]},
    'codec-sampler': {'net_utils/src/tcp/lz4_stats.rs': [('#[unsafe(no_mangle)]\npub fn sample(', '#[derive(Hash', '', '',
                                                          [('update(o, 1, seconds, ', 'Location::caller()', 68, 18)])]},
}
WINDOWS = {**dict.fromkeys((0x4e44fd0, 0x4e462b0, 0x4e46b50, 0x4e47060, 0x4e47ca0, 0x4e45700), 'lock'), 0x4e47900: 'owned',
           0x2b7a290: 'write-polls', 0x5ab5be0: 'write-polls', 0x4784e90: 'lz4-poll', 0x4781880: 'traffic-poll', 0x47855c0: 'codec-sampler'}


def lay_out(name, path, base):
    """Replace a source file by its laid-out form; the files with the names of #115 go below `base`."""
    text, files = layout.lay_out(path.read_text(), LAYOUT[name])
    path.write_text(text)
    for file, content in files.items():
        (base / file).parent.mkdir(parents=True, exist_ok=True)
        (base / file).write_text(content)


def copied(source, root, instead=()):
    """Copy of a harness with absolute paths to everything outside it; `instead` replaces such paths."""
    shutil.copytree(source, root)
    for path in root.rglob('Cargo.toml'):
        def absolute(match):
            real = Path(os.path.normpath(source / path.parent.relative_to(root) / match[1]))
            return match[0] if real.is_relative_to(source) else f'"{dict(instead).get(real, real)}"'
        path.write_text(re.sub(r'"((?:\.\./)+[^"]*)"', absolute, path.read_text()).replace('@ROOT@', str(ROOT)))


def build(root, out, env, *bases):
    flags = ' '.join(f'--remap-path-prefix={b}/=' for b in bases)
    return [closure.cargo(root, out / 'target', dict(env, RUSTFLAGS=flags))]


def lock(name):
    def run(out, env):
        deps = closure.cargo(WI / (T + 'raw-equal-wave2') / 'harness/tokio', out / 'deps', env)
        tokio, = deps.glob('libtokio-*.rlib')
        source, made = out / 'source', out / 'made'
        shutil.copytree(HERE / 'harness/lock', source)
        made.mkdir()
        lay_out(name, source / 'lib.rs', source)
        flags = ['--edition=2024', '-Copt-level=3', '-Ccodegen-units=4', '-Coverflow-checks=yes', '-Csave-temps', '--check-cfg', 'cfg(owned)',
                 *(['--cfg', 'owned'] if name == 'owned' else []), '--out-dir', made, '-L', f'dependency={deps}']
        closure.run(['rustc', '+1.95.0', '--crate-name', 'blocking', '--crate-type', 'rlib', *flags, '-Cembed-bitcode=yes',
                     '-Crelocation-model=pie', '--extern', f'tokio={tokio}', 'lib.rs'], env, source)
        closure.run(['rustc', '+1.95.0', '--crate-name', 'driver', *flags, '-Clto=thin',
                     '--extern', f"blocking={made / 'libblocking.rlib'}", 'driver.rs'], env, source)
        return [made]
    return run


def write_polls(out, env):
    source = out / 'wire'
    source.mkdir()
    shutil.copy(POLLS, source / 'lib.rs')
    lay_out('write-polls', source / 'lib.rs', source)
    copied(WI / (T + 'lz4-release') / 'harness', out / 'probe', [(POLLS, source / 'lib.rs')])
    return build(out / 'probe', out, env, source)


def reporter(name):
    def run(out, env):
        root = out / 'probe'
        copied(WI / (T + 'unwind-wave4') / 'harness' / name, root)
        for part in ('boundary', 'model', 'src'):
            shutil.copytree(WI / 'RE-012-node115-tcp-reports' / name / part, root / part)
        lay_out(name, root / 'model/src/lib.rs', root / 'model/src')
        return build(root, out, env, root / 'model/src', 'model/src')
    return run


def codec_sampler(out, env):
    root = out / 'probe'
    copied(WI / (T + 'codec-sampler') / 'harness', root)
    lay_out('codec-sampler', root / 'recorder/lib.rs', root / 'recorder')
    return build(root, out, env, root / 'recorder', 'recorder')


PROGRAMS = {'lock': lock('lock'), 'owned': lock('owned'), 'write-polls': write_polls, 'lz4-poll': reporter('lz4-poll'),
            'traffic-poll': reporter('traffic-poll'), 'codec-sampler': codec_sampler}


def location(size, line, column, text):
    return [text.decode('latin-1'), line, column] if 0 < size == len(text) else None


def node_location(image, va):
    """[path, line, column] of the panic Location at an address of #115, or None."""
    if image.section(va, 24) != '.data.rel.ro' or va not in image.pointer:
        return None
    size, line, column = struct.unpack('<QII', image.read(va + 8, 16))
    if size > 300 or not image.section(image.pointer[va], size):
        return None
    return location(size, line, column, image.read(image.pointer[va], size))


def compiled_location(obj, index, plus):
    """The same of what a relocation of a compiled object names."""
    _, _, sec, value, _ = obj.syms[index]
    if sec == 0 or sec >= 0xff00:
        return None
    at = value + plus
    raw, to = obj.section(sec)[at:at + 24], obj.relocations(sec).get(at)
    if len(raw) < 24 or not to:
        return None
    size, line, column = struct.unpack('<QII', raw[8:])
    _, _, where, start, _ = obj.syms[to[1]]
    return location(size, line, column, obj.section(where)[start + to[2]:][:size]) if size <= 300 and 0 < where < 0xff00 else None


def named(image, start):
    """offset of the operand -> (address, Location) for the base and net_utils Locations that the code of #115 names."""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    engine, out = Cs(CS_ARCH_X86, CS_MODE_64), {}
    engine.detail = True
    for i in engine.disasm(bytes(image.target.body(start, image.target.fdes[start]['end'] - start)), start):
        for o in i.operands:
            if o.type == 3 and i.reg_name(o.mem.base) == 'rip':
                va = i.address + i.size + o.mem.disp
                found = node_location(image, va)
                if found and found[0].startswith(OURS):
                    out[i.address - start + i.disp_offset] = va, found
    return out


def matched(image, folders, name):
    """One record for each window of a program."""
    target, out = image.target, {}
    starts = [s for s, n in WINDOWS.items() if n == name]
    for path in sorted({p for f in folders for p in Path(f).rglob('*.o') if 'no-opt' not in p.name}):
        raw = path.read_bytes()
        if raw[:4] != b'\x7fELF' or struct.unpack_from('<HH', raw, 16) != (1, 62):
            continue
        obj = uc.Object(raw)
        for _, sec, offset, size in obj.functions():
            for start in starts:
                if size != target.fdes[start]['end'] - start:
                    continue
                body, fields = obj.body(sec, offset, size)
                code = target.body(start, size)
                if not (uc.same_code(body, fields, code) and obj.relaxed(sec, offset, body, code)):
                    continue
                sites = {}
                for at, (kind, index, add) in sorted(obj.relocations(sec).items()):
                    if offset <= at < offset + size and kind == PC32:
                        found = compiled_location(obj, index, add + 4)
                        if found and not found[0].startswith('/'):
                            sites[str(at - offset)] = found
                row = {'start': hex(start), 'bytes': size, 'program': name, 'fields': [list(f) for f in fields],
                       'masked_sha256': closure.sha(closure.masked(body, fields)), 'locations': sites}
                require(out.setdefault(start, row) == row, f'{start:#x}: two compiled functions with other Locations')
    require(sorted(out) == sorted(starts), f'{name}: no compiled function has the code of ' +
            ', '.join(hex(s) for s in starts if s not in out))
    return [out[s] for s in sorted(out)]


def rebuild(image, scratch):
    """Every program twice, each with its own empty CARGO_HOME."""
    def one(job):
        name, turn = job
        home, out = scratch / f'{name}-{turn}-home', scratch / f'{name}-{turn}'
        home.mkdir()
        out.mkdir()
        rows = matched(image, PROGRAMS[name](out, closure.environment(home)), name)
        shutil.rmtree(out)
        return rows
    with ThreadPoolExecutor(int(os.environ.get('CLOSURE_PARALLEL', '4'))) as pool:
        done = list(pool.map(one, [(n, t) for t in 'ab' for n in PROGRAMS]))
    half = len(PROGRAMS)
    require(done[:half] == done[half:], 'the two builds differ')
    return sorted((r for rows in done[:half] for r in rows), key=lambda r: int(r['start'], 16))


def verdict(image, row):
    """The operands of a record that name a Location: (offset, address, Location, same in the build)."""
    target, start = image.target, int(row['start'], 16)
    require(WINDOWS.get(start) == row['program'], f'{start:#x}: not a window of this program')
    require(target.fdes.get(start, {}).get('end') == start + row['bytes'], f'{start:#x}: not the extent of its unwind entry')
    code = bytes(target.body(start, row['bytes']))
    require(closure.sha(closure.masked(code, row['fields'])) == row['masked_sha256'], f'{start:#x}: code outside relocation fields')
    at_call = {a for a, w in row['fields'] if w == 4 and code[a - 1] in (0xe8, 0xe9)}
    for a in sorted(at_call):
        to = start + a + 4 + struct.unpack_from('<i', code, a)[0]
        plt = target.secs['.plt']
        require(to in target.fdes or plt['address'] <= to < plt['address'] + plt['size'] or start <= to < start + row['bytes'],
                f'{start:#x}+{a:#x}: branch to {to:#x}, not an FDE start')
    fields, want, out = {a for a, _ in row['fields']}, named(image, start), []
    require({int(a) for a in row['locations']} <= fields, f'{start:#x}: a Location without a relocation field')
    placed = {(f, line, column) for f, parts in LAYOUT[row['program']].items() for p in parts for _, _, line, column in p[4]}
    for a, (va, found) in sorted(want.items()):
        have = row['locations'].get(str(a))
        if tuple(found) in placed:
            require(have == found, f'{start:#x}+{a}: #115 names {found}, the build {have}')
        out.append((a, va, found, have == found))
    for a, found in row['locations'].items():
        require(tuple(found) not in placed or int(a) in want, f'{start:#x}+{a}: #115 names no Location there')
    return out


def check(image, rows):
    require([int(r['start'], 16) for r in rows] == sorted(WINDOWS), 'one record per window')
    return {int(r['start'], 16): verdict(image, r) for r in rows}


def table(found):
    lines = ['address\tpath\tline\tcolumn\toperands\tfunctions']
    by = {}
    for start, sites in found.items():
        for _, va, (path, line, column), same in sites:
            if same:
                n, users = by.setdefault((va, path, line, column), [0, []])
                by[va, path, line, column][0] = n + 1
                if hex(start) not in users:
                    users.append(hex(start))
    lines += ['\t'.join([hex(k[0]), *map(str, k[1:]), str(n), ' '.join(u)]) for k, (n, u) in sorted(by.items())]
    return '\n'.join(lines) + '\n'


def controls(image, rows):
    base = next(r for r in rows if r['program'] == 'traffic-poll')
    site = next(a for a, l in base['locations'].items() if l[0] == 'base/src/lu.rs')
    other = next(a for a, l in base['locations'].items() if l != base['locations'][site] and l[0].startswith(OURS))

    def change(i, value):
        return lambda r: r['locations'][site].__setitem__(i, value)

    def swap(r):
        r['locations'][site], r['locations'][other] = r['locations'][other], r['locations'][site]
    cases = {'path': change(0, 'base/src/lv.rs'), 'line': change(1, base['locations'][site][1] ^ 1),
             'column': change(2, base['locations'][site][2] ^ 1), 'operand missing': lambda r: r['locations'].pop(site),
             'operand moved': lambda r: r['locations'].update({str(int(site) + 1): r['locations'].pop(site)}),
             'two Locations exchanged': swap, 'extent': lambda r: r.update(bytes=r['bytes'] - 1),
             'start': lambda r: r.update(start=hex(int(r['start'], 16) ^ 16)),
             'code digest bit': lambda r: r.update(masked_sha256=format(int(r['masked_sha256'], 16) ^ 1, '064x')),
             'relocation field missing': lambda r: r['fields'].pop(0), 'program': lambda r: r.update(program='lock')}
    for name, damage in cases.items():
        row = copy.deepcopy(base)
        damage(row)
        try:
            verdict(image, row)
        except ValueError as error:
            print(f'control rejected: {name} ({error})')
        else:
            raise SystemExit(f'control accepted: {name}')


def main():
    ap = argparse.ArgumentParser()
    for word in ('--self-test', '--rebuild', '--write'):
        ap.add_argument(word, action='store_true')
    args = ap.parse_args()
    image, path = data.Image(), HERE / 'records.json'
    if args.rebuild or args.write:
        (ROOT / 'work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / 'work') as scratch:
            built = rebuild(image, Path(scratch))
        print(f'{len(PROGRAMS)} programs built twice, registry-free, empty CARGO_HOME: records identical')
        if args.write:
            path.write_text(json.dumps(built, indent=1) + '\n')
        require(json.loads(path.read_text()) == built, 'the rebuild gives other records')
        print('rebuilt records equal records.json')
    rows = json.loads(path.read_text())
    found = check(image, rows)
    text = table(found)
    if args.write:
        (HERE / 'locations.tsv').write_text(text)
    require((HERE / 'locations.tsv').read_text() == text, 'locations.tsv is not the table of records.json')
    sites = [s for v in found.values() for s in v]
    print(f"{len(rows)} functions, {sum(r['bytes'] for r in rows)} bytes: code outside relocation fields equals #115")
    print(f"{len(sites)} operands of #115 there name a Location in base or net_utils; {sum(s[3] for s in sites)} name the same one in the "
          f"build, {len(text.splitlines()) - 1} objects")
    for start, v in found.items():
        for a, va, l, same in v:
            if not same:
                print(f'not laid out here: {start:#x}+{a} {va:#x} {l[0]}:{l[1]}:{l[2]}')
    if args.self_test:
        controls(image, rows)
    return 0


if __name__ == '__main__':
    sys.exit(main())
