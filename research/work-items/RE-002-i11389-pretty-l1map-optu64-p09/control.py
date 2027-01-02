"""Control: the harness with the three u64 users written pretty instead of compact.

Copies the harness to DIR/harness (with its repository-relative patch paths made absolute), swaps serde_json::to_vec( for serde_json::to_vec_pretty( in those three users of main,
builds it with the toolchain of rebuild.py and prints the size of the L1Map<String, Option<u64>> pretty collect_seq.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
TRIPLE = 'x86_64-unknown-linux-gnu'


def main():
    out = Path(sys.argv[1]).resolve()
    if out.exists() and any(sorted(out.iterdir())):
        raise SystemExit(f'{out} must be new or empty')
    shutil.copytree(HERE / 'harness', out / 'harness', ignore=shutil.ignore_patterns('target'))
    manifest = out / 'harness/Cargo.toml'
    root = HERE.parents[2]
    manifest.write_text(manifest.read_text().replace('"../../../../src/', f'"{root}/src/'))
    main_rs = out / 'harness/src/main.rs'
    text = main_rs.read_text()
    head, body = text.split('fn main() {', 1)
    assert body.count('serde_json::to_vec(&v)') == 3
    main_rs.write_text(head + 'fn main() {' + body.replace('serde_json::to_vec(&v)', 'serde_json::to_vec_pretty(&v)'))
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / 'target'), RUSTFLAGS='-C symbol-mangling-version=v0 -A warnings')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', TRIPLE, '--quiet',
                    '--manifest-path', str(out / 'harness/Cargo.toml')], check=True, env=env)
    elf = out / 'target' / TRIPLE / 'release/json-collect-seq'
    names = subprocess.run(['nm', '-S', '--defined-only', str(elf)], capture_output=True, text=True, check=True).stdout
    for line in names.splitlines():
        fields = line.split()
        if len(fields) >= 4 and re.search(r'collect_seq.*Iter.*String.*OptionyE', fields[3]) and 'Pretty' in fields[3]:
            print('control (u64 users pretty): L1Map<String, Option<u64>> pretty collect_seq', int(fields[1], 16), 'bytes')


if __name__ == '__main__':
    main()
