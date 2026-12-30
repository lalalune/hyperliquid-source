"""RE-002 #11364. Compile the #115 request and runtime probes, without running either."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tomllib

HERE = Path(__file__).resolve().parent
PREFIX = 'RE-001-node115-foundation-slack-alert-'


def build(out, name):
    probe = HERE.with_name(PREFIX + name)
    g = runpy.run_path(str(probe / 'rebuild.py'))
    if name == 'block-on':
        g = vars(g['R'])
    work = out / name
    work.mkdir()
    source, target = work / 'ws', work / 'target'
    packet = json.loads((probe / 'packet.json').read_bytes())
    g['setup'](source, packet)
    fixed = g['FIXED']
    # The original probe fixes the crate path to keep codegen unit ordering.
    # Use the already vendored Linux sources in the scratch copy only.
    manifest = source / 'Cargo.toml'
    header = '[patch.crates-io]'
    patch = f'native-tls = {{ path = "{fixed}/vendor/native-tls-0.2.12" }}'
    text = manifest.read_text(encoding="utf-8")
    if text.count(header) != 1:
        raise ValueError('patch header')
    manifest.write_text(text.replace(header, header + '\n' + patch), encoding="utf-8")
    lock = source / 'Cargo.lock'
    def versions():
        return {(pkg['name'], pkg['version'], pkg.get('checksum'))
                for pkg in tomllib.loads(lock.read_text(encoding="utf-8"))['package']}
    before = versions()
    fixed.symlink_to(source)
    try:
        subprocess.run(['cargo', '+1.95.0', 'update', '--offline', '-p', 'native-tls',
                        '--precise', '0.2.12', '--manifest-path', fixed / 'Cargo.toml'],
                       stderr=(work / 'update.log').open('w'), check=True)
    finally:
        fixed.unlink()
    if versions() - before != {('native-tls', '0.2.12', None)}:
        raise ValueError('unexpected package substitution')
    for cfg in packet['configurations']:
        units = cfg['units']
        g['compile_units'](source, units, target)
        dest = out / probe.name / cfg['name']
        dest.mkdir(parents=True)
        for path in (target / 'release/deps').glob('*.hl_hf_probe-*.hl_hf_probe.*.rcgu.o.rcgu.o'):
            shutil.copyfile(path, dest / path.name)
        print(name, units, 'units,', len(list(dest.iterdir())), 'objects', flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('out', type=Path)
    opts = cli.parse_args()
    root = HERE.parents[2]
    out = opts.out.resolve()
    if not out.is_relative_to((root / 'work').resolve()):
        cli.error('supply a fresh path under work/')
    out.mkdir()
    os.environ['CARGO_NET_OFFLINE'] = 'true'
    subprocess.run(['rustc', '+1.95.0', '-Vv'], check=True)
    subprocess.run(['cargo', '+1.95.0', '-V'], check=True)
    for name in ('request', 'block-on'):
        build(out, name)
