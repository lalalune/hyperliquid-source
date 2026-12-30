"""Compile the delay schedule probe in a fresh directory without running it."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
BASE = ROOT / 'research/work-items/RE-012-node115-delay-schedule-snapshot/model'


def build(out):
    out = out.resolve()
    model = out / 'model'
    shutil.copytree(BASE, model, ignore=shutil.ignore_patterns('target'))
    manifest = model / 'Cargo.toml'
    manifest.write_text(manifest.read_text(encoding="utf-8").replace('../../../../', str(ROOT) + '/'), encoding="utf-8")
    src = model / 'node/src'
    for name in ('connections.rs', 'profiled_mutex.rs', 'main.rs'):
        shutil.copyfile(HERE / name, src / name)
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / 'target'), RUSTC_BOOTSTRAP='1',
               RUSTFLAGS='-Zshare-generics=no -Csave-temps')
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--manifest-path', 'node/Cargo.toml', '--bin', 'hl', '--release', '--offline',
                    '--locked', '-j5', '-q', '--', '-Cllvm-args=-tail-dup-placement=false',
                    '-Cllvm-args=-likely-branch-weight=12',
                    '-Cllvm-args=-simplifycfg-branch-fold-threshold=0'], cwd=model, env=env, check=True)


if __name__ == '__main__':
    build(Path(sys.argv[1]))
