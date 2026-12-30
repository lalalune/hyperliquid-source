"""Compile the unchanged reporter expressions against the node #115 stream sources."""
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def bodies():
    # Include the private newtype and exactly the two production functions.
    tcp = ROOT/'src/net-utils/src/tcp'
    types = (tcp/'asynchronous.rs').read_text(encoding="utf-8")
    logs = (tcp/'asynchronous/logs.rs').read_text(encoding="utf-8")
    key = '#[repr(transparent)]\nstruct RegistryKey(Key);'
    if types.count(key) != 1:
        raise ValueError('registry representation changed')
    return '\n'.join([key, logs[logs.index('impl Serialize for RegistryKey'):logs.index('fn traffic_rows')],
                      logs[logs.index('// At 0x476f4a0'):logs.index('// At 0x4780a1b')]])


def build(cargo, messages, out):
    deps = (cargo/'release/deps').resolve()
    artifacts = [x for x in map(json.loads, messages.read_text(encoding="utf-8").splitlines())
                 if x['reason'] == 'compiler-artifact']

    def extern(*names):
        flags = []
        for name in names:
            lib, = [Path(f).resolve() for r in artifacts if r['target']['name'] == name
                    and (name != 'anyhow' or '/vendor/anyhow-' not in r['manifest_path'])
                    for f in r['filenames'] if f.endswith('.rlib')]
            if lib.parent != deps or not lib.name.startswith('lib'+name+'-'):
                raise ValueError(name)
            label = 'source_base' if name == 'node115_base' else name
            flags.extend(['--extern', f'{label}={lib}'])
        return flags

    out = out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if list(out.glob('*.o')):
        raise ValueError('choose a fresh output directory')
    snippet = out/'bodies.rs'
    snippet.write_text(bodies(), encoding="utf-8")
    rustc = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes',
             '-Ccodegen-units=16', '-L', f'dependency={deps}', '--out-dir', str(out)]
    subprocess.run(rustc + ['--crate-name', 'stream', '--crate-type=rlib', '-Clinker-plugin-lto',
                            str(HERE/'stream.rs')] + extern('node115_base', 'anyhow', 'chrono'), check=True)
    subprocess.run(rustc + ['--crate-name', 'line', '-Clto=thin', '-Csave-temps',
                            '--extern', 'node115_base='+str(out/'libstream.rlib'), str(HERE/'line.rs')]
                   + extern('chrono', 'serde', 'serde_json', 'tikv_jemallocator', 'net_utils'),
                   env=dict(os.environ, REPORT_BODIES=str(snippet)), check=True)


if __name__ == '__main__':
    build(*map(Path, sys.argv[1:]))
