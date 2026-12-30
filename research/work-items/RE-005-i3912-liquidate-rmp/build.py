"""Compile in a disposable tree, without editing any checkout source or vendor file."""
import os
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
HARNESS = Path('research/work-items/RE-010-i3912-action-serializers-rmp0814/harness')
PKG = Path('src/node115-alt-trading-action-serialize')
VENDOR = Path('src/node-runtime/vendor')
RMP = 'rmp-serde-1.3.0'


def build(out, control):
    if out.exists():
        raise ValueError('use a fresh output directory')
    tree = Path.cwd() / 'work/stop7-model'
    tree.mkdir()
    try:
        for p in (PKG, HARNESS, VENDOR / RMP):
            shutil.copytree(p, tree / p, ignore=shutil.ignore_patterns('target'))
        for base in (Path('src'), VENDOR):
            for p in base.iterdir():
                if not (tree / p).exists():
                    (tree / p).symlink_to(p.resolve())
        itoa = Path('research/work-items/RE-012-node115-tuple-line-writers')
        (tree / itoa).symlink_to(itoa.resolve())
        subprocess.run(['patch', '-p1', '-i', HERE / 'candidate.patch'], cwd=tree, check=True)
        if not control:
            enc = tree / VENDOR / RMP / 'src/encode.rs'
            marker = '    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>'
            source = enc.read_text(encoding="utf-8")
            if source.count(marker) != 1:
                raise ValueError('rmp-serde source changed')
            enc.write_text(source.replace(marker, '    #[inline(never)]\n' + marker), encoding="utf-8")
        env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_BUILD_JOBS='5',
                   CARGO_TARGET_DIR=str(out.resolve()), CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16')
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
                        '--target', 'x86_64-unknown-linux-gnu', '--manifest-path',
                        tree / HARNESS / 'Cargo.toml', '--bin', 'shared', '--',
                        '-Ccodegen-units=16'], env=env, check=True)
    finally:
        shutil.rmtree(tree)
