"""Build the three #115 byte visitors in a common crate, without loading the output."""
from pathlib import Path
import subprocess
import sys

ROOT = Path('research/work-items')
SHORT = ROOT/'RE-010-i3919-exchange-bin-visitors'
LONG = ROOT/'RE-010-i3919-exchange-locus-bin-cleanup'
sys.path.insert(0, str(ROOT/'RE-008-staking-cstaking-bin-48099b0'))
import edges


def sources():
    short = (SHORT/'probe.rs').read_bytes()
    reserve = (short[:short.index(b'#[derive')] + (SHORT/'reserve.rs').read_bytes()
               + short[short.index(b'type Input'):].replace(b'Locus', b'ReserveAccumulator'))
    allocator = (ROOT/'RE-010-i3919-exchange-begin-block-drops-wave4/probe/base/src/lib.rs').read_bytes()
    src = (b'#![allow(dead_code,non_snake_case)]\nuse failure::Error;\n'
           + allocator[allocator.index(b'use std::alloc::'):] + edges.LENGTH)
    for n, unit in enumerate([short, reserve, (LONG/'long.rs').read_bytes()]):
        start = unit.index(b'#[unsafe(no_mangle)]\npub fn wrong_length')
        end = unit.index(b'struct Context(InnerContext);') if n == 2 else len(unit)
        code = unit[unit.index(b'use failure::Error;'):start]+unit[end:]
        if n == 0:
            code = code.replace(b'use std::fmt;', b'')
        code = code.replace(b'pub fn parse(', b'pub fn parse%d('%n)
        src += b'\nmod p%d {\n'%n + code + b'\n}\n'
    return src, edges.sources()[1]


def build(tree, count):
    out = tree.resolve()/('group'+str(count))
    out.mkdir()
    deps = tree.resolve()/'build/release/deps'
    src, failure = sources()
    (out/'failure.rs').write_bytes(failure)
    (out/'probe.rs').write_bytes(src)
    rust = ['rustc', '+1.95.0', '--edition=2021', '-L', 'dependency='+str(deps)]
    for name in ['serde', 'rmp_serde']:
        lib, = sorted(deps.glob('lib'+name+'-*.rlib'))
        rust += ['--extern', name+'='+str(lib)]
    subprocess.run(rust+['-O', '-Coverflow-checks=yes', '-Cembed-bitcode=yes',
                         '--crate-type=rlib', 'failure.rs'], cwd=out, check=True)
    flags = [s for s in edges.old.FLAGS if not s.startswith('-Ccodegen-units=')]
    subprocess.run(rust+flags+['--extern', 'failure=libfailure.rlib', f'-Ccodegen-units={count}',
                               'probe.rs', '-o', 'lib.so'], cwd=out, check=True)


if __name__ == '__main__':
    for n in (6, 16, 1):
        build(Path(sys.argv[1]), n)
