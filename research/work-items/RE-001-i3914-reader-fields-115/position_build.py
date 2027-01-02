"""RE-001 #3914. Rerun two reader probes with the unmodified vendored memchr 2.8.2."""
import os
from pathlib import Path
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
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
        for file in sorted(path.rglob('Cargo.toml')):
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
    print(name, len(list(sorted(objects.iterdir()))), 'objects', flush=True)


if __name__ == '__main__':
    folder = Path(sys.argv[1]).resolve()
    folder.mkdir(exist_ok=True)
    for name in ('trading-state', 'p05-second'):
        build(folder, name)
