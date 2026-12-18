"""Rebuild only the licensed signature tracker probe in a scratch directory."""
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent / 'RE-011-i3917-bridge-signature-trackers'
PREVIOUS = HERE.parent / 'RE-011-i3917-bridge-withdrawal-count'


def build(directory):
    probe = directory / 'probe'
    shutil.copytree(PARENT / 'probe', probe, ignore=shutil.ignore_patterns('target'))
    base = probe / 'base/src/lib.rs'
    source = base.read_text()
    arm = 'Self::Large(rows) => rows.next(),'
    assert source.count(arm) == 1
    source = source.replace(arm, 'Self::Large(rows) => tree_next(rows),')
    base.write_text(source[:source.index('fn add(a: usize, b: usize)')] +
                    (HERE / 'add.rs').read_text() + (PREVIOUS / 'tree_next.rs').read_text())
    main = probe / 'src/main.rs'
    source = main.read_text()
    start = source.index('pub mod tally {')
    end = source.index('#[derive(', start)
    main.write_text(source[:start] + (HERE / 'tally.rs').read_text() + source[end:])
    args = ['--offline', '--locked', '-j', '4', '--manifest-path', str(probe / 'Cargo.toml'),
            '--target-dir', str(directory / 'target')]
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', *args, '--',
                    '-C', 'link-arg=-Wl,--emit-relocs'], check=True)
    shutil.copyfile(PREVIOUS / 'count_tests.rs', probe / 'src/count_tests.rs')
    shutil.copyfile(HERE / 'deposit.rs', probe / 'src/deposit.rs')
    main.write_text(main.read_text() + '\n#[cfg(test)] mod count_tests;\n#[cfg(test)] mod deposit;\n')
    subprocess.run(['cargo', '+1.95.0', 'test', *args], check=True)
    return (directory / 'target/release/signature_pair_probe').read_bytes()
