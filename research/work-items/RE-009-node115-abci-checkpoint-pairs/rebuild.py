"""Rebuild the typed checkpoint maps with stock dependencies, entirely offline."""
from pathlib import Path
import os
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/'RE-009-node115-abci-checkpoint-fields'/'probe'
PROFILES = {'low':16, 'high':8}


def cut(s, begin, end):
    i = s.index(begin)
    j = s.index(end, i)
    return s[:i]+s[j:]


def assemble(probe):
    """Share the surrounding fields with the four-window checkpoint witness."""
    shutil.copytree(BASE, probe, ignore=shutil.ignore_patterns('target'))
    shutil.copytree(HERE/'params', probe/'params')
    shutil.copyfile(HERE/'app.toml', probe/'app/Cargo.toml')
    shutil.copyfile(HERE/'Cargo.lock', probe/'Cargo.lock')
    shutil.copyfile(HERE/'cases.rs', probe/'app/src/cases.rs')
    app = probe/'app/src/main.rs'
    lib = probe/'fu/src/lib.rs'
    s = app.read_text(encoding="utf-8")
    it = s[s.index('pub enum L1Map<'):s.index('pub type User = Address;')]
    # Put collection support beside the bucket and time types.
    lib.write_text(lib.read_text(encoding="utf-8").split('use std::num::NonZeroU64;')[0]+(HERE/'buckets.rs').read_text(encoding="utf-8")+it, encoding="utf-8")
    s = cut(s, 'pub enum L1Map<', 'pub type User = Address;')
    s = s.replace('pub type User = Address;', '')
    s = cut(s, 'use std::collections::btree_map;', '#[derive(Clone, Copy')
    s = s.replace('PartialOrd, Ord)]', 'PartialOrd, Ord, Hash)]')
    s = cut(s, '#[repr(C)]\npub struct Row', '#[derive(Serialize)]\npub struct Exchange')
    s = cut(s, '#[derive(Serialize)]\npub struct BackstopLiquidatorTokenParams', '#[derive(Serialize)]\npub struct RateCurve')
    s = cut(s, '#[derive(Serialize)]\npub struct Reserves', '#[derive(Serialize)]\npub struct UserTokenLegState')
    s = cut(s, '#[derive(Serialize)]\npub struct BoleUserState', '#[derive(Serialize)]\npub struct BolePool')
    s = cut(s, '#[derive(Serialize)]\n#[serde(transparent)]\npub struct UserCounter', '#[inline(never)]\nfn save_r(')
    app.write_text(s.replace('fn main() {', (HERE/'maps.rs').read_text(encoding="utf-8")+
                   '\nfn main() {\n    black_box(save_flat as fn(&ExtraFlatten, &str) -> anyhow::Result<()>);'), encoding="utf-8")


def build(root):
    probe = root/'probe'
    assemble(probe)
    target = root/'target'
    cmd = ['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release', '-j1', '-p', 'app',
           '--manifest-path', probe/'Cargo.toml', '--target-dir', target]
    env = dict(os.environ, RUSTFLAGS='-Csave-temps', RAYON_NUM_THREADS='1', RUST_TEST_THREADS='1')
    for name, units in PROFILES.items():
        manifest = (BASE/'Cargo.toml').read_text(encoding="utf-8")
        if units != 16:
            manifest += f'\n[profile.release.package.app]\ncodegen-units={units}\n'
        (probe/'Cargo.toml').write_text(manifest, encoding="utf-8")
        subprocess.run(cmd, check=True, env=env)
        binpath = target/'release/app'
        deps = target/'release/deps'
        exe, = [x for x in deps.glob('app-????????????????') if x.samefile(binpath)]
        dest = root/name
        dest.mkdir()
        for p in deps.glob(exe.name+'.*.rcgu.o'):
            shutil.copyfile(p, dest/p.name)
        (dest/'Cargo.toml').write_text(manifest, encoding="utf-8")
    cmd[2] = 'test'
    subprocess.run(cmd, check=True, env=env)


if __name__ == '__main__':
    out = Path(sys.argv[1])
    for name in ('first', 'second'):
        build(out/name)
