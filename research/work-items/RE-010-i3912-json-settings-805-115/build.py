"""Build the two serde_json readers with the #3914 trading-state dependencies."""
import os
from pathlib import Path
import runpy
import subprocess
import sys


MANIFEST_EXTERNAL = frozenset(set())


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent/'RE-001-i3914-reader-operands-115/build.py'))
triple = base['H']['TRIPLE']


def dependencies(root):
    # Stage the existing pinned probe, retaining the target directory for rustc.
    stage = root/'trading-state'
    base['H']['stage']('trading-state', stage)
    for file in stage.rglob('Cargo.toml'):
        text = file.read_text().replace(str(base['VENDOR']/'serde_json-1.0.154'), str(base['JSON']))
        file.write_text(text.replace('"=1.0.154"', '"=1.0.152"'))
    lock = stage/'Cargo.lock'
    old = 'name = "serde_json"\nversion = "1.0.154"'
    if lock.read_text().count(old) != 1:
        raise ValueError('serde_json lock entry')
    lock.write_text(lock.read_text().replace(old, old.replace('154', '152')))
    keep = root/'trading-state.objects'
    keep.mkdir()
    flags = ['-C', 'linker='+str(base['NAMES']/'keep.sh'), '--cap-lints', 'allow',
             '--remap-path-prefix='+str(Path.home())+'=~']
    for crate, path in [('serde_core', base['VENDOR']/'serde_core-1.0.229'), ('serde_json', base['JSON'])]:
        flags.append(f"--remap-path-prefix={path}={base['TARGET_VENDOR']}/{crate}")
    target = stage/'target'
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL='0', KEEP=str(keep),
               CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags))
    subprocess.run(['cargo', '+1.95.0', '--config', f'target.{triple}.jemalloc.rustc-cfg=["prefixed"]',
                    'build', '--release', '--offline', '--locked', '--target', triple,
                    '--manifest-path', str(stage/'Cargo.toml')], check=True, env=env)
    return target


def compile_modes(root, target):
    dest = root/'settings.objects'
    dest.mkdir()
    deps = target/triple/'release/deps'
    host = target/'release/deps'
    args = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes',
            '-L', f'dependency={deps}', '-L', f'dependency={host}']
    for name in ['serde', 'serde_json', 'tikv_jemallocator']:
        lib, = deps.glob(f'lib{name}-*.rlib')
        args.extend(['--extern', f'{name}={lib}'])
    subprocess.run([*args, '-Ccodegen-units=16', '-Clto=thin', '-Csave-temps', '-Clinker=true',
                    '-Cllvm-args=-sroa-skip-mem2reg=true', '-Cllvm-args=-static-likely-prob=75',
                    '--out-dir', str(dest), str(HERE/'settings.rs')], check=True)


if __name__ == '__main__':
    check_manifest()
    root = Path(sys.argv[1]).resolve()
    root.mkdir(exist_ok=True)
    compile_modes(root, dependencies(root))
