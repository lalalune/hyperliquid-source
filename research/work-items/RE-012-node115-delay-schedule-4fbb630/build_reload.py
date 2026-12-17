"""Compile only, using the vendored rate-reload workspace and its lockfile."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

here = Path(__file__).resolve().parent
base = Path.cwd() / 'research/work-items/RE-012-node115-rate-reload'
out = Path(sys.argv[1]).resolve()
(out / 'src/bin').mkdir(parents=True)
for name in ['Cargo.lock', 'src/store.rs', 'src/lib.rs']:
    shutil.copyfile(base / name, out / name)
manifest = (base / 'Cargo.toml').read_text().replace('../../../src/', str(Path.cwd() / 'src') + '/')
(out / 'Cargo.toml').write_text(manifest)
shutil.copyfile(here / 'reload.rs', out / 'src/bin/same.rs')
subprocess.run(['cargo', '+1.95.0', 'build', '--manifest-path', str(out / 'Cargo.toml'),
                '--bin', 'same', '--release', '--locked', '--offline', '-j5', '-q'],
               env=dict(os.environ, RUSTFLAGS='-Csave-temps', CARGO_TARGET_DIR=str(out / 'target')),
               check=True)
