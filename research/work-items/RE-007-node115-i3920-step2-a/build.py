"""Offline, one job. Run from the repository root with a fresh run name."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
WORK = ROOT / 'work/i3920-step2-a'
HARNESS = HERE.parent / 'RE-007-node115-dex-registry-identity-batch-10/harness'
JEM = HERE.parent / 'RE-001-node115-l1map-sampler/jem.rs'
ORACLE = HERE.parent / 'RE-007-i3920-dex-metadata-reader/oracle.tsv'
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = '3cd8446c63d55ccd4a9908f5bf4388fc25984a79'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def path(name):
    check(re.fullmatch('[A-Za-z0-9_-]+', name), 'invalid build name')
    return WORK / name


def prepare(work):
    d = work / 'probe'
    files = sorted(p for p in HARNESS.rglob('*') if p.is_file() and 'target' not in p.parts)
    tree = b''.join(str(p.relative_to(HARNESS)).encode() + b'\0' + hashlib.sha256(p.read_bytes()).digest() for p in files)
    check(digest(tree) == '2466197d457ab2f00bdedae2be0c601c3066047705875a07480b129c8feacec1', 'batch 10 inputs')
    check(digest(JEM.read_bytes()) == '6fb976a2ad2daf0c8ae5d74f4ee4c9d7c6da5dff2d17f674e2d26ce7757d772b', 'allocator ABI')
    for src in files:
        dest = d / src.relative_to(HARNESS)
        dest.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(src, dest)
    lib = d / 'l/src/lib.rs'
    lib.write_text(lib.read_text(encoding="utf-8").split('pub fn exercise_all(')[0] + 'pub fn exercise_all(b:&[u8]) { dex::run(b); }\n', encoding="utf-8")
    # The compile-only driver needs the allocator ABI, no native allocator build.
    shutil.copyfile(JEM, d / 'b/src/jem.rs')
    main = d / 'b/src/main.rs'
    main.write_text('mod jem;\nfn main() {' + main.read_text(encoding="utf-8").split('fn main() {')[1], encoding="utf-8")
    b = d / 'b/Cargo.toml'
    b.write_text(b.read_text(encoding="utf-8").split('tikv-jemallocator')[0], encoding="utf-8")
    excluded = {'tikv-jemallocator', 'tikv-jemalloc-sys', 'libc', 'cc', 'find-msvc-tools', 'shlex'}
    toml = d / 'Cargo.toml'
    lines = [s for s in toml.read_text(encoding="utf-8").splitlines(True) if s.split(' ')[0] not in excluded]
    toml.write_text(''.join(lines).replace('../../../../src/', str(ROOT / 'src') + '/'), encoding="utf-8")
    lock = d / 'Cargo.lock'
    entries = lock.read_text(encoding="utf-8").replace(' "tikv-jemallocator",\n', '').split('[[package]]')
    lock.write_text('[[package]]'.join(s for s in entries if not any(f'name = "{k}"' in s for k in excluded)), encoding="utf-8")
    print('projected lock', digest(lock.read_bytes()))
    return d


def cases(work, libs, env):
    check(digest(ORACLE.read_bytes()) == 'b68fc70d59678870c952b83f56f912f53e94b16ad5ef34b884cf3e439080f537', 'oracle')
    rows = [r for r in ORACLE.read_text(encoding="utf-8").splitlines() if r.startswith(('main-array4\t', 'main-map4\t', 'main-set-', 'um-oiset-'))]
    check(len(rows) == 18, 'fixture count')
    cmd = ['rustc', '+1.95.0', '--edition=2021', '-Coverflow-checks=yes', '-Ccodegen-units=1',
           '-Ldependency=' + str(work / 'probe/target/release/deps'), str(HERE / 'cases.rs'), '-o', str(work / 'cases')]
    for name in ['alt_state_decode', 'serde', 'rmp', 'rmp_serde']:
        cmd.extend(['--extern', f'{name}={libs[name]}'])
    subprocess.run(cmd, env=env, check=True)
    data = subprocess.check_output([work / 'cases'], env=env, input='\n'.join(rows) + '\n', text=True)
    print(data, end='')
    return data


def build(work):
    work.mkdir(exist_ok=False, parents=True)
    d = prepare(work)
    env = dict(os.environ, CARGO_HOME=str(work / 'home'), CARGO_TARGET_DIR=str(d / 'target'),
               TMPDIR=str(work), CARGO_BUILD_JOBS='1', CARGO_NET_OFFLINE='true', CARGO_INCREMENTAL='0',
               CARGO_ENCODED_RUSTFLAGS='-Csymbol-mangling-version=v0\x1f-Cllvm-args=-import-instr-limit=70')
    for k in ('RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER', 'RUSTFLAGS'):
        env.pop(k, None)
    dex = d / 'l/src/dex.rs'
    original = dex.read_text(encoding="utf-8")
    key = '#[derive(De)]\npub enum MainOrHip3'
    check(original.count(key) == 1 and original.count('BTreeSet<usize>') == 2, 'projected source')
    typed = original.replace(key, (HERE / 'perp.rs').read_text(encoding="utf-8") + key).replace('BTreeSet<usize>', 'BTreeSet<Perp>')
    for group, units, source in [('plain', 24, original), ('lower', 24, typed), ('upper', 3, typed)]:
        out = work / group
        out.mkdir()
        if dex.read_text(encoding="utf-8") != source:
            dex.write_text(source, encoding="utf-8")
        linker = out / 'capture'
        shutil.copyfile(HERE / 'capture.sh', linker)
        linker.chmod(0o700)
        env['OBJECTS'] = str(out)
        print(group, 'units', units, 'dex.rs', digest(dex.read_bytes()), flush=True)
        cmd = ['cargo', '+1.95.0', 'rustc', '--locked', '--offline', '--release', '-j1',
               '--message-format=json', '-p', 'alt_state_decode_bin', '--config',
               f'profile.release.package.alt_state_decode.codegen-units={units}', '--', f'-Clinker={linker}']
        events = subprocess.check_output(cmd, env=env, cwd=d, text=True)
        libs = {}
        for ev in map(json.loads, events.splitlines()):
            if ev['reason'] == 'compiler-message' and ev['message']['level'] == 'error':
                raise ValueError(ev['message']['rendered'])
            if ev['reason'] == 'compiler-artifact':
                for filename in ev['filenames']:
                    if filename.endswith('.rlib'):
                        libs[ev['target']['name']] = filename
        check(len(list(out.glob('*.o'))) == units, 'post-LTO capture')
        if group != 'plain':
            result = cases(work, libs, env)
            (out / 'cases.log').write_text(result, encoding="utf-8")


if __name__ == '__main__':
    check(digest((ROOT / 'artifacts/node/115/hl-node').read_bytes()) == NODE, 'node #115')
    print('RE-007-node115-i3920-step2-a #3920', NODE, BASE)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True), end='')
    print(subprocess.check_output(['cargo', '+1.95.0', '-V'], text=True), end='')
    build(path(sys.argv[1]))
