"""Compile the #115 pool and its observer against the locked admission dependencies."""
from pathlib import Path
import argparse
import json
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
IP = HERE.parents[2] / 'src/net-utils/src/ip_semaphore'


def build(messages, directory, control):
    rows = [json.loads(line) for line in messages.read_text(encoding="utf-8").splitlines()]
    args = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes']
    deps = set()
    for key in ('node115_base', 'chrono', 'tikv_jemallocator', 'parking_lot',
                'tokio', 'rand', 'rayon_core'):
        lib, = (Path(f).resolve(strict=True) for r in rows if r['reason'] == 'compiler-artifact'
                and r['target']['name'] == key for f in r['filenames'] if f.endswith('.rlib'))
        deps.add(lib.parent)
        args.extend(['--extern', key+'='+str(lib)])
    root, = deps
    args += ['-L', 'dependency='+str(root)]
    directory.mkdir()
    directory = directory.resolve()
    lib = directory / 'libobserver.rlib'
    subprocess.run(args+['--crate-type=rlib', '--crate-name=observer', '-Ccodegen-units=16',
                         '-Clinker-plugin-lto', '-Crelocation-model=pic', str(IP/'observer.rs'),
                         '-o', str(lib)], check=True)
    # As in the factory comparison, only the module boundary changes. Keep
    # the source lines intact for the registration and acquisition Locations.
    source = IP.with_suffix('.rs').read_text(encoding="utf-8")
    if control:
        start = source.index('            profile: match')
        end = source.index('        }\n    }', start)
        source = source[:start] + (HERE/'observer-first.txt').read_text(encoding="utf-8") + source[end:]
    declaration = '#[path = "ip_semaphore/observer.rs"]\nmod observer;'
    if source.count(declaration) != 1:
        raise ValueError('observer declaration')
    (directory/'ip_semaphore.rs').write_text(source.replace(declaration, 'extern crate observer;\n'), encoding="utf-8")
    (directory/'ip_semaphore').mkdir()
    shutil.copyfile(IP/'profile.rs', directory/'ip_semaphore/profile.rs')
    shutil.copyfile(HERE/'main.rs', directory/'main.rs')
    subprocess.run(args+['--crate-name=ip_admission', '-Ccodegen-units=15',
                         '--cfg', 'feature="tokio-permits"', '--extern', 'observer='+str(lib),
                         '-Crelocation-model=pie', '-Clto=thin', '-Csave-temps',
                         '--remap-path-prefix='+str(directory)+'=net_utils/src',
                         '--out-dir', str(directory), str(directory/'main.rs')], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('messages', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--control', action='store_true', help='rebuild the earlier observer binding')
    opts = parser.parse_args()
    build(opts.messages, opts.directory, opts.control)
