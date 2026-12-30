"""Rebuild only the licensed signature tracker probe in a scratch directory."""
from pathlib import Path
import os
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent / 'RE-011-i3917-bridge-signature-trackers'
PREVIOUS = HERE.parent / 'RE-011-i3917-bridge-withdrawal-count'


def remap_std():
    """Keep std panic Locations at /rustc/COMMIT/ when the toolchain has rust-src installed."""
    sysroot = subprocess.run(['rustc', '+1.95.0', '--print', 'sysroot'], check=True, capture_output=True, text=True).stdout.strip()
    info = subprocess.run(['rustc', '+1.95.0', '-vV'], check=True, capture_output=True, text=True).stdout
    commit = next(line.split()[1] for line in info.splitlines() if line.startswith('commit-hash:'))
    return '--remap-path-prefix=%s/lib/rustlib/src/rust=/rustc/%s' % (sysroot, commit)


def build(directory):
    probe = directory / 'probe'
    shutil.copytree(PARENT / 'probe', probe, ignore=shutil.ignore_patterns('target'))
    base = probe / 'base/src/lib.rs'
    source = base.read_text(encoding="utf-8")
    arm = 'Self::Large(rows) => rows.next(),'
    assert source.count(arm) == 1
    source = source.replace(arm, 'Self::Large(rows) => tree_next(rows),')
    base.write_text(source[:source.index('fn add(a: usize, b: usize)')] +
                    (HERE / 'add.rs').read_text(encoding="utf-8") + (PREVIOUS / 'tree_next.rs').read_text(encoding="utf-8"), encoding="utf-8")
    main = probe / 'src/main.rs'
    source = main.read_text(encoding="utf-8")
    start = source.index('pub mod tally {')
    end = source.index('#[derive(', start)
    main.write_text(source[:start] + (HERE / 'tally.rs').read_text(encoding="utf-8") + source[end:], encoding="utf-8")
    args = ['--offline', '--locked', '-j', '4', '--manifest-path', str(probe / 'Cargo.toml'),
            '--target-dir', str(directory / 'target')]
    env = dict(os.environ, RUSTFLAGS='--remap-path-prefix=%s=/build' % directory)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', *args, '--',
                    '-C', 'link-arg=-Wl,--emit-relocs', remap_std()], check=True, env=env)
    shutil.copyfile(PREVIOUS / 'count_tests.rs', probe / 'src/count_tests.rs')
    shutil.copyfile(HERE / 'deposit.rs', probe / 'src/deposit.rs')
    main.write_text(main.read_text(encoding="utf-8") + '\n#[cfg(test)] mod count_tests;\n#[cfg(test)] mod deposit;\n', encoding="utf-8")
    subprocess.run(['cargo', '+1.95.0', 'test', *args], check=True)
    return (directory / 'target/release/signature_pair_probe').read_bytes()
