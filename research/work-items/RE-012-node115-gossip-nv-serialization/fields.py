"""Build the separate #115 dependency comparison from locked, offline RE-008 inputs."""
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-node115-consensus-number-fields'))
from hex_replay import VERSION, build, compile_hex, check, sha
import verify_integer


def compile_fields(out, dest):
    cache = Path.home() / '.cargo/registry/cache'
    archive = next(sorted(cache.glob('*/'+VERSION+'.crate')))
    itoa = next(sorted(cache.glob('*/'+verify_integer.CRATE+'.crate')))
    build(dest)
    compile_hex(dest, archive)
    check(sha(itoa.read_bytes()) == verify_integer.ARCHIVE, 'itoa archive')
    verify_integer.build(itoa, dest)
    deps = dest / 'release/deps'
    args = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes',
            '-Crelocation-model=pie', f'-Ldependency={deps}', f'-Ldependency={dest}',
            f'--extern=impl_serde={dest}/libimpl_serde.rlib']
    for name in ('serde', 'serde_json'):
        lib, = sorted(deps.glob(f'lib{name}-*.rlib'))
        args.append(f'--extern={name}={lib}')
    rlib = out / 'libfields.rlib'
    subprocess.run(args + ['--crate-type=rlib', '--crate-name=fields', '-Ccodegen-units=16',
                           '-Cllvm-args=-inlinehint-threshold=300', HERE/'fields.rs',
                           '-o', rlib], check=True)
    (out/'integer.o').write_bytes((dest/'integer.o').read_bytes())
    subprocess.run(args + ['--test', f'--extern=fields={rlib}', HERE/'cases.rs',
                           '-o', out/'cases'], check=True)
    subprocess.run([out/'cases', '--test-threads=1'], check=True)


if __name__ == '__main__':
    out = Path(sys.argv[1]).resolve()
    out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as temp:
        compile_fields(out, Path(temp))
