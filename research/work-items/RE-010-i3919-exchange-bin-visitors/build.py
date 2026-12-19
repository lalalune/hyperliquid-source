"""Compile both byte visitors and controls without running them."""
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
    src = (HERE/'probe.rs').read_bytes()
    reserve = (src[:src.index(b'#[derive')] + (HERE/'reserve.rs').read_bytes()
               + src[src.index(b'type Input'):].replace(b'Locus', b'ReserveAccumulator'))
    for name, probe, err in [('reader', src, failure),
                             ('reserve', reserve, failure),
                             ('inline', reserve.replace(b'#[inline(never)]\n    fn deserialize',
                                                        b'#[inline(always)]\n    fn deserialize'), failure),
                             ('accept', src.replace(b'ctx: Context,', b'ctx: u8,'), failure),
                             ('outline', src, failure.replace(b'#[inline]', b'#[inline(never)]'))]:
        sym, raw, fields, _ = adapter.old.build(root/name, deps, probe, failure=err)
        print(name, len(raw), sha(raw), sym, len(fields))


if __name__ == '__main__':
    build(Path(sys.argv[1]))
