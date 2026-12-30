"""Prepare the RE-007 mark-collection join probe in temporary storage only. MIT."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
FOLD = HERE.parent
ROOT = FOLD.parents[2]
CORE = ROOT / 'src/net-utils/vendor/rayon-core-1.12.1'
USERS = FOLD.parent / 'RE-012-node115-tcp-write-polls/cleanup-tail/src/main.rs'
FLAGS = '-Csave-temps -Csymbol-mangling-version=v0 --remap-path-prefix=$ROOT=/src'
HELPER, JOIN = 0x29f9d30, 0x2951bf0
UNITS = {HELPER: 5, JOIN: 3}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def checked(file, digest):
    raw = file.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == digest, 'unexpected input ' + file.name)
    return raw.decode()


def setup(tmp):
    core = tmp / CORE.name
    shutil.copytree(CORE, core)
    registry = core / 'src/registry.rs'
    source = checked(registry, 'bcfedc6d51eade2bedc30271ab8b21e98700e45f74bd8967d02ae6fe17f73a94')
    registry.write_text(source + '\n' + (HERE/'dispatch.rs').read_text(encoding="utf-8"), encoding="utf-8")
    join = core / 'src/join/mod.rs'
    source = checked(join, '7638c0fc1da1a2d2b14673c8a2e0f87d26c24232cebee26fd334bdc2caa80886')
    old = 'registry::in_worker(|worker_thread, injected| unsafe {'
    new = ('registry::in_worker_join(oper_a, oper_b, |oper_a: A, oper_b: B| '
           'move |worker_thread: &WorkerThread, injected| unsafe {')
    require(source.count(old) == 1, 'join dispatch boundary')
    join.write_text(source.replace(old, new), encoding="utf-8")

    code = tmp / 'probe'
    shutil.copytree(FOLD/'src', code/'src')
    shutil.copytree(FOLD/'px', code/'px')
    shutil.copy(FOLD/'Cargo.lock', code)
    manifest = (FOLD/'Cargo.toml').read_text(encoding="utf-8")
    for path in re.findall(r'path = "(\.\./[^"]+)"', manifest):
        resolved = (FOLD/path).resolve()
        manifest = manifest.replace('"' + path + '"', '"' + str(core if resolved == CORE else resolved) + '"')
    (code/'Cargo.toml').write_text(manifest, encoding="utf-8")
    with (code/'src/tests.rs').open('a') as file:
        file.write((HERE/'tests.rs').read_text(encoding="utf-8"))
    return code


def select(code, va):
    source = (FOLD/'src/main.rs').read_text(encoding="utf-8")
    if va == HELPER:
        # Keep upstream LinkedList monomorphizations in a different unit.
        text = checked(USERS, '8c35c00c9e8a8c82873b96319bbc6c826051585eeec8724b1f54d3d8e39deb47')
        company = text[text.index('mod company {'):text.index('#[cfg(feature = "vecpad")]\nmod vecpad')]
        source = source.replace('fn main() {', 'fn main() {\n    company::keep();') + '\n' + company
    (code/'src/main.rs').write_text(source, encoding="utf-8")


def run(code, dest, va, test=False):
    select(code, va)
    cmd = ['cargo', '+1.95.0', 'test' if test else 'rustc', '--release', '--offline', '--locked', '--']
    cmd += ['--test-threads=1'] if test else [f'-Ccodegen-units={UNITS[va]}']
    env = dict(os.environ, CARGO_BUILD_JOBS='1', CARGO_NET_OFFLINE='true',
               CARGO_TARGET_DIR=str(dest), RUSTFLAGS=FLAGS.replace('$ROOT', str(ROOT)),
               RAYON_NUM_THREADS='1', CARGO_INCREMENTAL='0')
    for key in ('CARGO_ENCODED_RUSTFLAGS', 'JEMALLOC_OVERRIDE'):
        env.pop(key, None)
    print('$', ' '.join(cmd), 'in $TMP/probe', hex(va), flush=True)
    glob = 'mark_collect-*.mark_collect.*-cgu.*.rcgu.o'
    objects = dest/'release/deps'
    before = set(objects.glob(glob))
    p = subprocess.run(cmd, cwd=code, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if p.returncode:
        raise RuntimeError(p.stdout.replace(str(ROOT), '$ROOT'))
    for line in p.stdout.splitlines():
        if line.startswith(('warning:', 'test ', 'running ')):
            print(line.replace(str(ROOT), '$ROOT'))
    return sorted(set(objects.glob(glob)) - before)
