"""RE-001 #3914. Rerun two reader probes with the unmodified vendored memchr 2.8.2."""
import os
from pathlib import Path
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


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
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

B = runpy.run_path(str(HERE.parent/'RE-001-i3914-reader-operands-115/build.py'))
H, VENDOR = B['H'], B['VENDOR']


def build(folder, name):
    path, objects = folder/name, folder/(name+'.objects')
    if path.exists():
        raise ValueError('use a fresh build directory')
    objects.mkdir()
    H['stage'](name, path)
    lock = path/'Cargo.lock'
    versions = lock.read_text()
    for crate, old, new in [('serde_json', '1.0.154', '1.0.152'), ('memchr', '2.8.3', '2.8.2')]:
        key = f'name = "{crate}"\nversion = "{old}"'
        if versions.count(key) != 1:
            raise ValueError(key)
        versions = versions.replace(key, key.replace(old, new))
        for file in path.rglob('Cargo.toml'):
            text = file.read_text().replace(str(VENDOR/f'{crate}-{old}'),
                                            str(B['JSON'].parent/f'{crate}-{new}'))
            file.write_text(text.replace(f'"={old}"', f'"={new}"'))
    lock.write_text(versions)
    flags = ['-C', 'linker='+str(B['NAMES']/'keep.sh'), '--cap-lints', 'allow',
             '--remap-path-prefix='+str(Path.home())+'=~']
    for crate, src in [('serde_core', VENDOR/'serde_core-1.0.229'), ('serde_json', B['JSON'])]:
        flags.append(f"--remap-path-prefix={src}={B['TARGET_VENDOR']}/{crate}")
    env = dict(os.environ, CARGO_TARGET_DIR=str(path/'target'), CARGO_INCREMENTAL='0',
               KEEP=str(objects), CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags))
    triple = H['TRIPLE']
    subprocess.run(['cargo', '+1.95.0', '--config', f'target.{triple}.jemalloc.rustc-cfg=["prefixed"]',
                    'build', '--release', '--offline', '--locked', '--target', triple,
                    '--manifest-path', str(path/'Cargo.toml'), *H['BUILDS'][name][1]],
                   check=True, env=env)
    print(name, len(list(objects.iterdir())), 'objects', flush=True)


if __name__ == '__main__':
    check_manifest()
    folder = Path(sys.argv[1]).resolve()
    folder.mkdir(exist_ok=True)
    for name in ('trading-state', 'p05-second'):
        build(folder, name)
