"""MIT. Rebuild only the two small offline Rayon drivers, one job at a time."""
from pathlib import Path
import hashlib
import os
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/i3916-step2-a'
SRC = ROOT / 'src/node115-risk-mark-collect'
TAIL = HERE.parent / 'RE-012-node115-tcp-write-polls/cleanup-tail'
DEQUE = HERE.parent / 'RE-002-node115-rayon-bridge-jobs/vendor/crossbeam-deque-0.8.5'
CMD = ['cargo', '+1.95.0', 'rustc', '-j1', '--offline', '--locked', '--release',
       '--manifest-path', 'Cargo.toml', '--bin', 'recon', '--', '-Csave-temps', '-Ccodegen-units=4']


def sha(data):
    return hashlib.sha256(data).hexdigest()


def prepare(stage):
    # Adapt paths alone, retaining the original locked graph except for the
    # vendored deque revision used by RE-012's validated Location probe.
    (stage / 'src').mkdir()
    shutil.copytree(TAIL / 'px', stage / 'px')
    toml = (SRC / 'Cargo.toml').read_text(encoding="utf-8").replace('path = "../', f'path = "{ROOT}/src/')
    toml = toml.replace(str(ROOT / 'src/net-utils/vendor/crossbeam-deque-0.8.8'), str(DEQUE))
    lock = (SRC / 'Cargo.lock').read_text(encoding="utf-8")
    assert lock.count('"0.8.8"') == 1
    (stage / 'Cargo.toml').write_text(toml, encoding="utf-8")
    (stage / 'Cargo.lock').write_text(lock.replace('"0.8.8"', '"0.8.5"'), encoding="utf-8")
    return sha(toml.replace(str(ROOT), '$ROOT').encode()), sha((stage / 'Cargo.lock').read_bytes())


def build(out):
    out.mkdir()
    with tempfile.TemporaryDirectory(dir=WORK) as name:
        stage = Path(name)
        print('staged Cargo.toml (root normalized) and Cargo.lock', *prepare(stage), flush=True)
        env = dict(os.environ, TMPDIR=name, RUSTUP_TOOLCHAIN='1.95.0',
                   CARGO_TARGET_DIR=str(stage / 'target'), CARGO_INCREMENTAL='0',
                   CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='1', CFLAGS='-g0',
                   CARGO_PROFILE_RELEASE_LTO='thin', CARGO_PROFILE_RELEASE_CODEGEN_UNITS='2',
                   RUSTFLAGS=f'--remap-path-prefix={stage}=/driver --remap-path-prefix={ROOT}=/src')
        prune = (HERE / 'prune.rs').read_text(encoding="utf-8")
        cond = '(state[10] == 0 && state[7] == 0)'
        assert prune.count(cond) == 1
        for name, source in [('before', prune.replace(cond, '((state[7] | state[10]) == 0)')),
                             ('prune', prune),
                             ('marks', (TAIL / 'src/main.rs').read_text(encoding="utf-8")
                              .replace('#[cfg(feature = "company")]', '')
                              .replace('#[cfg(feature = "vecpad")]', '#[cfg(any())]'))]:
            (stage / 'src/main.rs').write_text(source, encoding="utf-8")
            print(name, sha(source.encode()), ' '.join(CMD), flush=True)
            proc = subprocess.run(CMD, cwd=stage, env=env, capture_output=True, text=True)
            if proc.returncode:
                raise RuntimeError(proc.stderr[-3000:])
            print('build OK', sorted({line for line in proc.stderr.splitlines()
                                     if line.startswith('warning:') and '`' not in line[:11]}))
            dest = out / name
            dest.mkdir()
            release = stage / 'target/release'
            objs = list((release / 'deps').glob('recon-*.recon.*-cgu.*.rcgu.o'))
            assert len(objs) == 4
            for obj in objs:
                shutil.copyfile(obj, dest / obj.name)
            shutil.copy(release / 'recon', dest / 'recon')
            # Execute only the just-built synthetic fixtures.
            run = subprocess.check_output([dest / 'recon'], cwd=stage,
                                          env=dict(env, RAYON_NUM_THREADS='1'), text=True)
            (dest / 'cases.log').write_text(run, encoding="utf-8")
            print(name, 'cases', len(run.splitlines()), 'stdout', sha(run.encode()), flush=True)


if __name__ == '__main__':
    WORK.mkdir(exist_ok=True, parents=True)
    top = Path(tempfile.mkdtemp(prefix='pair-', dir=WORK))
    print(top.relative_to(ROOT), flush=True)
    for letter in 'AB':
        build(top / letter)
