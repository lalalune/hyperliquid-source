#!/usr/bin/env python3
"""Ten matched transport functions emit base/src/u.rs 531:9 of #115 when their block_in_place call stands there.

    verify.py --check                     no compiler: recorded bodies and Locations against #115
    verify.py --self-test                 the same with damaged records, which must fail
    verify.py --sources                   the moved sources are the matched sources but for white space and comments
    verify.py --rebuild OUT [NAME...]     build (all or the named builds) in the folder OUT and compare with the records
    verify.py --rebuild OUT --record ...  the same, and write the records
"""
import argparse
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import elf
import layout
import sources

ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').exists())
TRIPLE = 'x86_64-unknown-linux-gnu'
RECORDS, BODIES = HERE / 'records.json', HERE / 'bodies.bin'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def require(ok, text):
    if not ok:
        raise ValueError(text)


def short(path):
    """Library files without the folder and the release: `library/alloc/src/..`, `crate tokio/src/..`."""
    path = re.sub(r'^.*/(library/(?:core|alloc|std)/src/)', r'\1', path)
    path = re.sub(r'^/.*/(?:z_vendor|vendor|index\.crates\.io-[0-9a-f]+)/([\w-]+?)(?:-\d+\.\d+[^/]*)?/', r'crate \1/', path)
    return re.sub(r'^/.*/tree/', 'packet ', path)  # a source of the build that was not moved


def windows():
    """{start: end} of the registered windows."""
    out = {}
    for path in [ROOT / 'research/byte-windows.json', *sorted((ROOT / 'research/byte-windows').glob('*.json'))]:
        for w in json.loads(path.read_text()).get('windows', []):
            out[w['start']] = w['end']
    return out


def check(records, bodies, registry):
    node, seen = elf.Node(ROOT / 'artifacts/node/115/hl-node'), {}
    for start, r in records['windows'].items():
        va = int(start, 16)
        body = bodies[r['at']:r['at'] + r['bytes']]
        require(len(body) == r['bytes'], f'{start}: body is cut')
        require(hashlib.sha256(body).hexdigest() == r['sha256'], f'{start}: body digest')
        require(registry.get(va) == va + r['bytes'], f'{start}: no registered window of {r["bytes"]} bytes')
        mask = {i for o, n in r['fields'] for i in range(o, o + n)}
        target = node.read(va, r['bytes'])
        bad = [i for i in range(len(body)) if body[i] != target[i] and i not in mask]
        require(not bad, f'{start}: {len(bad)} bytes differ outside relocation fields')
        require(all(any(o <= s[0] < o + n for o, n in r['fields']) for s in r['sites']), f'{start}: a site is no field')
        for at, address, *place in r['sites']:
            to = va + at + 4 + int.from_bytes(target[at:at + 4], 'little', signed=True)
            require(hex(to) == address, f'{start}+{at}: #115 names {to:#x}')
            path, line, column = node.location(to)
            require([short(path), line, column] == place, f'{start}+{at}: #115 has {short(path)}:{line}:{column}')
            seen.setdefault(address, []).append(f'{start}+{at}')
        # Every Location that #115 names in this body must be a site or be listed as different.
        listed = {s[0] for s in r['sites']} | {d[0] for d in r['different']}
        for o, n in r['fields']:
            if n == 4 and o not in listed:
                to = va + o + 4 + int.from_bytes(target[o:o + 4], 'little', signed=True)
                require(not node.location(to), f'{start}+{o}: a Location of #115 is not in the record')
    return seen


def words(text):
    return re.sub(r'\s+', '', layout.blank(text)[0])


def moved(name, top):
    """Lay out one build; returns the build, the remap flags and the number of positions checked."""
    b = sources.BUILDS[name]
    layout.tree(ROOT, top, b['copies'], b.get('edits'))
    before = {f: (top / f).read_text() for f in b['moves']}
    flags = layout.move(top, b['moves'])
    n = 0
    for i, (file, group) in enumerate(sorted(b['moves'].items())):
        text = words(before[file])
        for target, _, start, anchors in group:
            made = top / 'at' / str(i) / target
            lines = made.read_text().split('\n')
            code = '\n'.join(lines)
            a = layout.once(code, layout.flat(start))
            whole = words(code[a:layout.item(code, a)])
            require(text.count(whole) == 1, f'{file}: the moved {start!r} is not the matched source')
            for what, (line, column) in anchors.items():
                there = words(lines[line - 1][column - 1:] + '\n' + '\n'.join(lines[line:line + 40]))
                want = words(what.partition('¦')[2])
                require(lines[line - 1][:column - 1].strip() == '' and there.startswith(want), f'{target}:{line}:{column} is not {want}')
                n += 1
    return b, flags, n


def run(cmd, env, cwd=None):
    r = subprocess.run([str(c) for c in cmd], env=env, cwd=cwd, capture_output=True, text=True)
    if r.returncode:
        errors = ['error' + e[:900] for e in ('\n' + r.stderr).split('\nerror')[1:]]
        raise ValueError(f'{cmd[0]} failed\n' + '\n'.join(errors[:6]))


def build(name, out, tokio):
    """The post-LTO objects of one build."""
    top = out / 'tree'
    shutil.rmtree(top, ignore_errors=True)
    b, flags, _ = moved(name, top)
    if not (out / 'libjemalloc.a').exists():
        (out / 'libjemalloc.a').write_bytes(b'!<arch>\n')  # jemalloc is not compiled; it stays an undefined symbol
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / 'target'), CARGO_INCREMENTAL='0', JEMALLOC_OVERRIDE=str(out / 'libjemalloc.a'),
               CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=str(HERE / 'link.sh'))
    cargo = ['--release', '--offline', '--target', TRIPLE, '--locked']
    if 'manifest' in b:
        env.update(RUSTFLAGS='', RUSTC_WRAPPER=str(HERE / 'wrap.sh'), REMAP=' '.join(flags))
        manifest = top / b['manifest']
        run(['cargo', '+1.95.0', 'build', '--manifest-path', manifest, *cargo, *b.get('after', [])], env, manifest.parent)
        found = str(out / 'target' / TRIPLE / 'release/**/*.objs')
    else:  # the packet calls rustc itself: Tokio once with cargo, then library and driver
        env['CARGO_PROFILE_RELEASE_CODEGEN_UNITS'] = '64'
        deps = out / 'target' / TRIPLE / 'release/deps'
        if not tokio:
            run(['cargo', '+1.95.0', 'build', '--manifest-path', ROOT / sources.TOKIO, *cargo], env)
            tokio += [*sorted(glob.glob(f'{deps}/libtokio-*.rlib')), *sorted(glob.glob(f'{deps}/libtikv_jemallocator-*.rlib'))]
        folder = top / Path(b['lib']).parent
        common = ['--edition=2024', '--target', TRIPLE, '-Copt-level=3', '-Coverflow-checks=yes', '-Awarnings', '--out-dir', top,
                  '-L', f'dependency={deps}', '-L', f'dependency={out}/target/release/deps']
        run(['rustc', '+1.95.0', '--crate-name', b['crate'], '--crate-type', 'rlib', *common, '-Ccodegen-units=4', '-Cembed-bitcode=yes',
             '-Crelocation-model=pie', '--extern', f'tokio={tokio[0]}', *b['cfg'], *flags, top / b['lib']], env)
        run(['rustc', '+1.95.0', '--crate-name', 'driver', *common, '-Ccodegen-units=4', '-Clto=thin', f'-Clinker={HERE}/link.sh',
             '--extern', f'{b["crate"]}={top}/lib{b["crate"]}.rlib', '--extern', f'tikv_jemallocator={tokio[1]}', folder / 'driver.rs'], env)
        found = str(top / '*.objs')
    objects = [Path(f).read_bytes() for d in sorted(glob.glob(found, recursive=True)) for f in sorted(glob.glob(d + '/*.o'))]
    require(objects, f'{name}: no objects')
    for d in sorted(glob.glob(found, recursive=True)):
        shutil.rmtree(d)
    shutil.rmtree(top)
    return objects


def compare(name, objects):
    """{start: record} of the wanted windows of one build."""
    node, out = elf.Node(ROOT / 'artifacts/node/115/hl-node'), {}
    registry = windows()
    want, near = {va: registry[va] - va for va in sources.BUILDS[name]['want']}, {}
    for data in objects:
        o = elf.Object(data)
        for symbol, body, relocations in o.functions():
            for va, size in want.items():
                if len(body) != size:
                    continue
                fields = elf.fields(relocations)
                mask = {i for a, n in fields for i in range(a, a + n)}
                target = node.read(va, size)
                bad = sum(body[i] != target[i] and i not in mask for i in range(size))
                if bad:
                    near[va] = min(near.get(va, (size, '')), (bad, symbol))
                    continue
                sites, different = [], []
                for at, kind, to, addend in relocations:
                    if kind not in (2, 4):
                        continue
                    address = va + at + 4 + int.from_bytes(target[at:at + 4], 'little', signed=True)
                    theirs, ours = node.location(address), o.location(to, addend + 4)
                    if not (theirs or ours):
                        continue
                    theirs, ours = ([short(x[0]), *x[1:]] if x else None for x in (theirs, ours))
                    if theirs == ours:
                        sites.append([at, hex(address), *ours])
                    else:
                        different.append([at, hex(address), theirs, ours])
                r = dict(build=name, function=re.sub(r'17h[0-9a-f]{16}E', 'E', symbol), bytes=size, body=body, fields=fields, sites=sites, different=different)
                old = out.get(hex(va))
                if not old or len(different) < len(old['different']):
                    out[hex(va)] = r
    missing = {hex(v): near.get(v, 'no function of this size') for v in want if hex(v) not in out}
    return out, missing


def load():
    if not RECORDS.exists():
        return {}
    bodies = BODIES.read_bytes()
    return {s: dict(r, body=bodies[r['at']:r['at'] + r['bytes']]) for s, r in json.loads(RECORDS.read_text())['windows'].items()}


def rebuild(out, names, record):
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    have, fresh = load(), {}
    tokio, failed = [], []
    for name in names or sources.BUILDS:
        began = time.time()
        try:
            new, missing = compare(name, build(name, out, tokio))
        except ValueError as error:
            new, missing = {}, str(error)
        if missing:
            print(name + ': FAILED', missing, flush=True)
            failed.append(name)
        for start, r in new.items():
            old = have.get(start)
            if record:
                fresh[start] = r
            else:
                require(old and all(old[k] == json.loads(json.dumps(r[k])) for k in ('bytes', 'fields', 'sites', 'different')), f'{start}: the record differs')
                a, b = bytearray(old['body']), bytearray(r['body'])
                for o, n in r['fields']:
                    a[o:o + n] = b[o:o + n] = bytes(n)
                require(a == b, f'{start}: another body')
            for at, address, theirs, ours in r['different']:
                print(f'    {start}+{at} {address}: #115 {theirs}, here {ours}' + (' ASKED' if address in sources.LOCATIONS else ''))
        size = sum(f.stat().st_size for f in sorted((out / 'target').rglob('*')) if f.is_file()) >> 20
        print(f'{name}: {time.time() - began:.0f} s, folder {size} MB;', ', '.join(f'{s} {r["bytes"]} bytes equal outside fields, {len(r["sites"])} Locations equal, {len(r["different"])} not' for s, r in new.items()), flush=True)
        if size > 60:
            shutil.rmtree(out / 'target')
            tokio.clear()
    if record and fresh:
        have = load() | fresh
        data, table = b'', {}
        for start in sorted(have, key=lambda s: int(s, 16)):
            r = have[start]
            table[start] = dict(build=r['build'], function=r['function'], bytes=r['bytes'], at=len(data), sha256=hashlib.sha256(r['body']).hexdigest(),
                                  fields=r['fields'], sites=r['sites'], different=r['different'])
            data += r['body']
        BODIES.write_bytes(data)
        RECORDS.write_text('{"target": "%s", "windows": {\n' % DIGEST + ',\n'.join(f'"{s}": {json.dumps(r)}' for s, r in table.items()) + '}}\n')
    require(not failed, f'failed: {failed}')


def self_test(records, bodies, registry):
    def broken(change):
        r, b = json.loads(json.dumps(records)), bytearray(bodies)
        change(r['windows'], b)
        try:
            seen = check(r, bytes(b), registry)
            return sum(len(seen.get(x, [])) for x in sources.LOCATIONS) != 20
        except ValueError:
            return True

    first, last = list(records['windows'])[0], list(records['windows'])[-1]

    def exchange(w, b):
        w[first], w[last] = w[last], w[first]

    def code(w, b):
        r = w[first]
        free = next(i for i in range(r['bytes']) if not any(o <= i < o + n for o, n in r['fields']))
        b[r['at'] + free] ^= 1
        r['sha256'] = hashlib.sha256(bytes(b[r['at']:r['at'] + r['bytes']])).hexdigest()

    tests = {'one code byte': code,
             'line + 1': lambda w, b: w[first]['sites'][0].__setitem__(3, w[first]['sites'][0][3] + 1),
             'column + 1': lambda w, b: w[first]['sites'][0].__setitem__(4, w[first]['sites'][0][4] + 1),
             'other path': lambda w, b: w[first]['sites'][0].__setitem__(2, 'other.rs'),
             'other address': lambda w, b: w[first]['sites'][0].__setitem__(1, '0x64f01c0'),
             'site moved': lambda w, b: w[first]['sites'][0].__setitem__(0, w[first]['sites'][0][0] + 1),
             'site left out': lambda w, b: w[first]['sites'].pop(0),
             'two functions exchanged': exchange}

    for name, change in tests.items():
        require(broken(change), f'control not detected: {name}')
    print(f'self-test: {len(tests)} of {len(tests)} damaged records are refused')


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--check', action='store_true')
    p.add_argument('--self-test', action='store_true')
    p.add_argument('--sources', action='store_true')
    p.add_argument('--rebuild', metavar='OUT')
    p.add_argument('--record', action='store_true')
    p.add_argument('names', nargs='*')
    a = p.parse_args()
    if a.rebuild:
        rebuild(a.rebuild, a.names, a.record)
        return
    if a.sources:
        import tempfile
        n = 0
        for name in a.names or sources.BUILDS:
            with tempfile.TemporaryDirectory() as t:
                n += moved(name, Path(t).resolve() / 'tree')[2]
        print(f'sources: {n} positions in {len(a.names or sources.BUILDS)} builds hold the matched code')
        return
    records, bodies, registry = json.loads(RECORDS.read_text()), BODIES.read_bytes(), windows()
    require(records['target'] == DIGEST, 'other target')
    seen = check(records, bodies, registry)
    ours = {x: seen.get(x, []) for x in sources.LOCATIONS}
    w = records['windows'].values()
    print(f'{len(w)} windows, {sum(r["bytes"] for r in w)} bytes: equal outside {sum(len(r["fields"]) for r in w)} relocation fields')
    for x, at in ours.items():
        node = elf.Node(ROOT / 'artifacts/node/115/hl-node').location(int(x, 16))
        print(f'{x} {node[0]} {node[1]}:{node[2]}: {len(at)} operands in {len({y.partition("+")[0] for y in at})} functions')
    print(f'{sum(len(r["different"]) for r in w)} other operands name a Location that was not asked')
    require(set(records['windows']) == {hex(x) for b in sources.BUILDS.values() for x in b['want']}, 'other windows')
    require(all(sum(s[1] in ours for s in r['sites']) == 2 for r in w), 'a function without its two operands')
    if a.self_test:
        self_test(records, bodies, registry)


if __name__ == '__main__':
    main()
