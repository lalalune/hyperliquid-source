"""Make isolated, locked variants of the existing ABCI writer build."""
from pathlib import Path
import os
import shutil
import subprocess
import sys

BASE = Path('research/work-items/RE-009-node115-abci-rmp-f64-serialize-field/probe')
RMPS = Path('src/node-runtime/vendor/rmp-serde-1.3.0')
RMP = Path('src/node115-db/vendor/rmp-0.8.14')


def edit(path, old, new, count=1):
    text = path.read_text(encoding="utf-8")
    if text.count(old) != count:
        raise ValueError((path, old))
    path.write_text(text.replace(old, new), encoding="utf-8")


def build(out, variant):
    probe = out / 'probe'
    if not probe.exists():
        shutil.copytree(BASE, probe, ignore=shutil.ignore_patterns('target'))
        shutil.copytree(RMPS, out/'rmps')
        shutil.copytree(RMP, out/'rmp')
        for path, tag, hint in [(out/'rmps/src/encode.rs', '    fn serialize_f64(self, v: f64)', '    #[inline(never)]'),
                                (out/'rmp/src/encode/dec.rs', 'pub fn write_f64<W: RmpWrite>', '#[inline(always)]')]:
            edit(path, tag, hint+'\n'+tag)
        with (probe/'Cargo.toml').open('a') as f:
            f.write('\n[patch.crates-io]\nrmp-serde = { path = "../rmps" }\nrmp = { path = "../rmp" }\n')
        lock = probe/'Cargo.lock'
        parts = lock.read_text(encoding="utf-8").split('[[package]]')
        for n, section in enumerate(parts):
            if section.startswith(('\nname = "rmp"\n', '\nname = "rmp-serde"\n')):
                parts[n] = ''.join(s for s in section.splitlines(True) if not s.startswith(('source =', 'checksum =')))
        lock.write_text('[[package]]'.join(parts), encoding="utf-8")
    main = Path('app/src/main.rs')
    text = (BASE/main).read_text(encoding="utf-8").replace('oracle_px:', 'partial_liquidation_cooldown:').replace('last_px:', '#[serde(rename = "A")]\n    amount:')
    field = {'option': 'Option<f64>', 'narrow': 'Option<f32>', 'required': 'f64'}[variant]
    (probe/main).write_text(text.replace(': f64,', ': '+field+','), encoding="utf-8")
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release', '-j4',
                    '--manifest-path', probe/'Cargo.toml', '--target-dir', out/'target'],
                   env=dict(os.environ, RUSTFLAGS='-Csave-temps'), check=True)


if __name__ == '__main__':
    build(Path(sys.argv[1]), sys.argv[2])
