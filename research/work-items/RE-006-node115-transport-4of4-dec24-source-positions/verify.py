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
# Programs of earlier packets: crate, {source: files as in LAYOUT}, more path prefixes that rustc sees, more flags.
IMPL_READ, IMPL_WRITE = 'impl<S: AsyncRead + Unpin> Stream<S> {\n', 'impl<S: AsyncWrite + Unpin> Stream<S> {\n'
TCP, NET, ITEMS = 'net_utils/src/tcp/', 'src/net-utils/src/', 'research/work-items/'
EXACT = {TCP + 'tcp_stream.rs': [('    pub async fn read_exact(', '    /// 0x2b780d0 returns', IMPL_READ, '}', [('-> Result<usize> ', '{', 45, 80)])]}
CONNECT = {TCP + 'tcp_stream.rs': [('    /// 0x5ab3b90 checks the saved', '}\n\n/// The optional', 'impl Stream<TcpStream> {\n', '}',
                                    [('-> Result<Self> ', '{', 33, 60)])]}
DROPS, SEMAPHORE = 'RE-012-i3911-exchange-future-drops/up/src/', 'RE-012-node115-ip-semaphore-constructor/'
TRACKER = 'RE-012-i3911-rate-buckets-tracker-load-477dea0/harness'


def block(first):
    return {'base/src/u.rs': [(first + 'fn maybe_block_in_place<R>(', '\n\n', '', '', [('if blocking {\n        ', 'tokio::task::block_in_place(', 531, 9)])]}


def decoder(name):
    source = f'RE-012-node115-transport-{name}/src/'
    return (T + 'raw-equal-wave4/harness/' + name, {ITEMS + source + 'main.rs': block('')}, ['../../../' + source], '')


SHARED = {
    'tcp-timed': (T + 'unwind-wave6/harness/tcp-timed', {NET + 'tcp/asynchronous.rs': EXACT}, [], ''),
    'read-exact': (T + 'unwind-wave2/harness/async-greeting', {NET + 'tcp/asynchronous.rs': EXACT}, [], ''),
    'chunk-write': (T + 'unwind-wave2/harness/chunk-write', {NET + 'tcp/asynchronous.rs': {
        TCP + 'write.rs': [('    pub(super) async fn write_timed(', '    #[cfg(feature = "tcp-client")]\n    pub(super) async fn write_raw', IMPL_WRITE, '}',
                            [('-> Result<()> ', '{', 15, 120)])]}}, [], ''),
    'stream-connect': (T + 'data-wave1/harness/stream-connect', {NET + 'tcp/client.rs': CONNECT}, [], ''),
    'connect': ('RE-006-node115-transport-unwind-closure-dec24/connect', {NET + 'tcp/client.rs': CONNECT}, [], ''),
    'greeting': ('RE-006-node115-transport-unwind-closure-dec24/request-inlined', {ITEMS + DROPS + 'tcp.rs': {
        TCP + 'tcp_stream.rs': [('    pub async fn read_exact(', '}\n\n\n#[repr(C)]\nstruct FrameRead', 'impl Stream {\n', '}',
                                 [('-> Result<usize> ', '{', 45, 80), ('-> Result<(u32, u8)> ', '{', 50, 73)])],
        TCP + 'write.rs': [('    pub async fn write_bincode<', '    pub fn read_bincode', 'impl Stream {\n', '}',
                            [('description: &str) -> Result<()> ', '{', 11, 17)])],
        TCP + 'read.rs': [('impl TcpRead<', None, '', '', [('description: &str) -> Result<D> ', '{', 19, 110)])]}},
        [ITEMS + 'RE-012-i3911-gossip-request-inlined/up/src/../../../' + DROPS], ''),
    'receive': (T + 'data-wave3/harness/receive-select', {NET + 'channel.rs': {
        'net_utils/src/channel.rs': [('    pub async fn recv(&mut self)', '    /// For synchronous callers', 'impl<T> Receiver<T> {\n', '}',
                                      [('-> Option<T> ', '{', 97, 47)])]}}, [], ''),
    'ip-semaphore': (T + 'unwind-wave2/harness/ip-semaphore', {ITEMS + SEMAPHORE + 'net-utils/src/ip_semaphore.rs': {
        'net_utils/src/ip_semaphore.rs': [
            ('    /// 0x47710e0 returns', '    #[cfg(feature = "tokio-permits")]\n    #[inline(never)]\n    pub(crate) fn try_acquire_owned',
             'impl Pool {\n', '}', [('per_ip_semaphores: ', 'PerIp::new(', 28, 35)])]}},
        ['../../../../../' + ITEMS + SEMAPHORE + 'src/../net-utils/src/'], '--cfg node115_observer_layout'),
    'local-semaphore': (T + 'data-wave7/harness/local-semaphore', {'src/node115-base/src/l1_map.rs': {
        'base/src/l1_map/entry.rs': [('    #[inline(always)]\n    pub fn into_mut(self)', '    pub fn remove_entry',
                                      "impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {\n", '}', [('map.get_mut(idx).', 'expect(', 64, 17)])]}}, [], ''),
    'tracker': (TRACKER, {ITEMS + TRACKER + '/base/src/file_mod_time_tracker.rs': {
        'base/src/file_mod_time_tracker.rs': [('    /// Load watched file', '    #[track_caller]\n    pub fn load(',
                                               'impl<T: DeserializeOwned + Serialize> FileModTimeTracker<T> {\n', '}',
                                               [('unwrap_or_else(move |error| {\n            ', 'report(', 119, 17)])]}}, ['base/src/'], ''),
    'rate-charge': (T + 'read-fields-wave2/harness/rate-charge', {NET + 'rate_config.rs': {
        'base/src/file_mod_time_tracker.rs': [('impl<S: MultiplierStore> LimitSource for TrackedMultiplier<S> {', '#[cfg(test)]\nmod reload_tests', '', '',
                                               [('self.store.', 'report_with(', 62, 13)])]}}, [], ''),
    'shared-encode': (T + 'data-wave3/harness/shared-encode', {NET + 'tcp/write.rs': block('pub(crate) ')}, [], ''),
    'abci-decode': decoder('abci-decode'), 'consensus-decode': decoder('consensus-decode'),
}
WINDOWS = {**dict.fromkeys((0x4e44fd0, 0x4e462b0, 0x4e46b50, 0x4e47060, 0x4e47ca0, 0x4e45700), 'lock'), 0x4e47900: 'owned',
           0x2b7a290: 'write-polls', 0x5ab5be0: 'write-polls', 0x4784e90: 'lz4-poll', 0x4781880: 'traffic-poll', 0x47855c0: 'codec-sampler',
           0x2b698f0: 'tcp-timed', 0x5ab3a50: 'read-exact', 0x5ab6ce0: 'chunk-write', 0x2b782e0: 'stream-connect', 0x5ab3b90: 'connect',
           0x2b780d0: 'greeting', 0x2b79e30: 'greeting', 0x2b7a140: 'greeting', 0x2ced6b0: 'receive', 0x47710e0: 'ip-semaphore',
           0x476fb90: 'local-semaphore', 0x477dea0: 'tracker', 0x59db3a0: 'rate-charge',
           **dict.fromkeys((0x2700cc0, 0x2701050, 0x27013e0, 0x2701770), 'shared-encode'), 0x26fe940: 'abci-decode', 0x27005e0: 'consensus-decode'}


def layouts(name):
    return [LAYOUT[name]] if name in LAYOUT else list(SHARED[name][1].values())


def lay_out(files, path, base):
    """Replace a source file by its laid-out form; the files with the names of #115 go below `base`."""
    text, files = layout.lay_out(path.read_text(), files)
    path.write_text(text)
    for file, content in files.items():
        (base / file).parent.mkdir(parents=True, exist_ok=True)
        (base / file).write_text(content)


def copied(source, root, instead=()):
    """Copy of a harness with absolute paths to everything outside it; `instead` replaces such paths."""
    shutil.copytree(source, root)
    for path in sorted(root.rglob('Cargo.toml')):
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
        tokio, = sorted(deps.glob('libtokio-*.rlib'))
        source, made = out / 'source', out / 'made'
        shutil.copytree(HERE / 'harness/lock', source)
        made.mkdir()
        lay_out(LAYOUT[name], source / 'lib.rs', source)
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
    lay_out(LAYOUT['write-polls'], source / 'lib.rs', source)
    copied(WI / (T + 'lz4-release') / 'harness', out / 'probe', [(POLLS, source / 'lib.rs')])
    return build(out / 'probe', out, env, source)


def reporter(name):
    def run(out, env):
        root = out / 'probe'
        copied(WI / (T + 'unwind-wave4') / 'harness' / name, root)
        for part in ('boundary', 'model', 'src'):
            shutil.copytree(WI / 'RE-012-node115-tcp-reports' / name / part, root / part)
        lay_out(LAYOUT[name], root / 'model/src/lib.rs', root / 'model/src')
        return build(root, out, env, root / 'model/src', 'model/src')
    return run


def codec_sampler(out, env):
    root = out / 'probe'
    copied(WI / (T + 'codec-sampler') / 'harness', root)
    lay_out(LAYOUT['codec-sampler'], root / 'recorder/lib.rs', root / 'recorder')
    return build(root, out, env, root / 'recorder', 'recorder')


def mirror(root, copies):
    """The checkout as links, with real copies of the crates and packets in `copies`. Sources are changed only there."""
    for part in ('src', 'research/work-items'):
        (root / part).mkdir(parents=True)
        for path in (ROOT / part).iterdir():
            if path.name in copies:
                shutil.copytree(path, root / part / path.name)
            else:
                (root / part / path.name).symlink_to(path)


def shared(name):
    def run(out, env):
        folder, sources, more, flags = SHARED[name]
        root = out / 'mirror'
        crate = root / ITEMS / folder
        copies = {folder.split('/')[0], *(s.removeprefix(ITEMS).removeprefix('src/').split('/')[0] for s in sources)}
        if name == 'greeting':
            copies.add('RE-012-i3911-gossip-request-inlined')  # its #[path] to the source goes up from this folder
        mirror(root, copies)
        for source, files in sources.items():
            lay_out(files, root / source, (root / source).parent)
        if name == 'local-semaphore':  # as in data wave 7: this one function in a crate of its own
            text = (ROOT / 'src/net-utils/src/ip_semaphore.rs').read_text()
            start = text.index('#[inline(never)]\npub(crate) fn local_semaphore<')
            (crate / 'src/window.rs').write_text(text[start:text.index('\n}\n', start) + 3])
            (crate / 'Cargo.toml').write_text((crate / 'Cargo.toml').read_text().replace('@ROOT@', str(root)))
        bases = [*((root / s).parent for s in sources), *(root / m if m.startswith(ITEMS) else m.rstrip('/') for m in more)]
        prefixes = ' '.join(f"--remap-path-prefix={str(b).rstrip('/')}/=" for b in bases)
        return [closure.cargo(crate, out / 'target', dict(env, RUSTFLAGS=f'-Csave-temps {flags} {prefixes}'))]
    return run


PROGRAMS = {**{name: shared(name) for name in SHARED}, 'lock': lock('lock'), 'owned': lock('owned'), 'write-polls': write_polls, 'lz4-poll': reporter('lz4-poll'),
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
    for path in sorted({p for f in folders for p in sorted(Path(f).rglob('*.o')) if 'no-opt' not in p.name}):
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
                        if found and found[0].startswith(OURS):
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
    placed = {(f, line, column) for files in layouts(row['program']) for f, parts in files.items() for p in parts for _, _, line, column in p[4]}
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
