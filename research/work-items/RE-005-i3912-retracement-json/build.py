import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
HARNESS = Path('research/work-items/RE-010-alt-action-serializers/harness')


def build(out, plain=False):
    if out.exists():
        raise ValueError('use a fresh build directory')
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        tree = Path(tmp)
        shutil.copytree(HARNESS, tree / HARNESS, ignore=shutil.ignore_patterns('target'))
        (tree / 'src').symlink_to(ROOT / 'src')
        itoa = Path('research/work-items/RE-012-node115-tuple-line-writers')
        (tree / itoa).symlink_to(ROOT / itoa)
        src = (HERE / 'probe.rs').read_text(encoding="utf-8")
        if plain:
            src = src.replace(', #[serde(skip)] std::cell::Cell<()>', '')
        (tree / HARNESS / 'src/bin/probe.rs').write_text(src, encoding="utf-8")
        env = dict(os.environ, CARGO_BUILD_JOBS='5', RUSTFLAGS='-C save-temps',
                   CARGO_TARGET_DIR=str(out.resolve()), CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16')
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
                        '--target', 'x86_64-unknown-linux-gnu', '--manifest-path',
                        tree / HARNESS / 'Cargo.toml', '--bin', 'probe', '--', '-Ccodegen-units=16'],
                       env=env, check=True)
