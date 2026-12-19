"""Compile the alternate Locus byte visitor and controls without executing them."""
from pathlib import Path
import os
import subprocess
import sys

PRIOR = Path("research/work-items/RE-008-staking-cstaking-bin-48099b0")
sys.path.insert(0, str(PRIOR))
import census as adapter

HERE = Path(__file__).resolve().parent
sha = adapter.sha


def build(root):
    root = root.resolve()
    root.mkdir()
    env = dict(os.environ, CARGO_HOME=str(root/'home'), CARGO_TARGET_DIR=str(root/'build'),
               RUSTFLAGS=f'-Cembed-bitcode=yes --remap-path-prefix={Path.cwd()}=/src')
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--release', '--locked', '-j4',
                    '--manifest-path', adapter.old.MANIFEST, '-p', 'rmp-serde', '-p', 'serde'],
                   check=True, env=env)
    deps = root/'build/release/deps'
    failure = adapter.split((PRIOR/'probe.rs').read_bytes())[1]
    jem = Path('research/work-items/RE-010-i3919-exchange-begin-block-drops-wave4/probe/base/src/lib.rs').read_bytes()
    src = (HERE/'long.rs').read_bytes() + jem[jem.index(b'use std::alloc::'):]
    plain = src.replace(b'first: Option<usize>,', b'first: [u64; 2],')
    owned = src.replace(b'first: Option<usize>,', b'first: Vec<u64>,').replace(
        b'next: [[u64; 4]; 17],', b'next: [[u64; 3]; 22], last: u64,')
    for name, probe in [('reader', src), ('plain', plain), ('owned', owned)]:
        sym, raw, fields, _ = adapter.old.build(root/name, deps, probe, failure=failure)
        print(name, len(raw), sha(raw), sym, len(fields))


if __name__ == '__main__':
    build(Path(sys.argv[1]))
