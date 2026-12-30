# SPDX-License-Identifier: MIT
"""Retain the actual post-ThinLTO object, without linking or running mybin."""
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

P = Path(__file__).resolve().parent
BASE = P.parent / 'RE-015-node115-info-api-position-filter-closure'
W = Path('work/i3921-step2-a').resolve()
W.mkdir(exist_ok=True, parents=True)
os.environ.update(CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='1', TMPDIR=str(W))
sys.path.insert(0, 'tools')
spec = importlib.util.spec_from_file_location('old_filter', BASE / 'reproduce.py')
old = importlib.util.module_from_spec(spec)
spec.loader.exec_module(old)

CMD = ('cargo +1.95.0 rustc -q -j1 --offline --locked --release -p mybin -- '
       '-Csave-temps -Clinker=true').split()


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def inputs():
    hashes = {}
    for line in (BASE / 'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        digest, name = line.split()
        if name == 'reproduce.py' or name.startswith('harness/'):
            assert sha((BASE / name).read_bytes()) == digest
            hashes[name] = digest
    assert len(hashes) == 9
    return dict(sorted(hashes.items()))


def copy_inputs(directory):
    # Only the eight locked harness inputs, never an existing target directory.
    for name in inputs():
        if name.startswith('harness/'):
            dest = Path(directory) / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(BASE / name, dest)
    return Path(directory) / 'harness'


def library(label):
    text = (BASE / 'harness/mylib/src/lib.rs').read_text(encoding="utf-8")
    assert text.count(old.OLD) == 1
    if label == 'base':
        return text
    if label == 'then':
        return text.replace(old.OLD, old.BOOL_THEN)
    return text[:text.rindex('    #[inline(never)]')] + (P / 'filtered.rs').read_text(encoding="utf-8") + '}\n'


def build():
    if not __debug__:
        raise SystemExit('assertions required')
    assert sha(old.NODE.read_bytes()) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
    inputs()
    for cmd in (['rustc', '+1.95.0', '-vV'], ['cargo', '+1.95.0', '-V']):
        subprocess.run(cmd, check=True)
    # The sys crate only records link metadata. Avoid a native jemalloc build.
    override = os.environ.get('JEMALLOC_OVERRIDE', '/usr/lib/libjemalloc.so')
    assert Path(override).is_file()
    print('JEMALLOC_OVERRIDE=' + override, *CMD, flush=True)
    for label in ('first', 'second', 'base', 'then'):
        with tempfile.TemporaryDirectory(dir=W) as temp:
            h = copy_inputs(temp)
            (h / 'mylib/src/lib.rs').write_text(library(label), encoding="utf-8")
            env = dict(os.environ, JEMALLOC_OVERRIDE=override, CARGO_TARGET_DIR=str(h / 'target'))
            subprocess.run(CMD, cwd=h, check=True, env=env)
            objs = (h / 'target/release/deps').glob('mybin-*.mybin.*.rcgu.o')
            obj, = (o for o in objs if old.symbols(o, '8call_mut17h'))
            assert len(old.symbols(obj, '12position_row17h')) == 1
            raw = obj.read_bytes()
            (W / (label + '.o')).write_bytes(raw)
            print(label, sha(raw), 'closure diff', old.diff_count(
                old.dis(old.NODE, *old.TWIN), old.dis(obj, symbol=old.symbols(obj, '8call_mut17h')[0])),
                flush=True)
    assert (W / 'first.o').read_bytes() == (W / 'second.o').read_bytes()


def native(cases):
    """Replace harness-only return stubs in a separate synthetic test build."""
    with tempfile.TemporaryDirectory(dir=W) as temp:
        h = copy_inputs(temp)
        (h / 'mylib/src/lib.rs').write_text(library('first'), encoding="utf-8")
        (h / 'mylib/examples').mkdir()
        shutil.copyfile(P / 'fixtures.rs', h / 'mylib/examples/fixtures.rs')
        model = h / 'myerr/src/lib.rs'
        text = model.read_text(encoding="utf-8")
        for before, after in [
            ('black_box((self, &user, dex));\n            1',
             'black_box((self, &user, dex));\n            -37'),
            ('black_box(None)\n    }\n    #[inline(never)]\n    pub fn tiers',
             'Some(3.25)\n    }\n    #[inline(never)]\n    pub fn tiers'),
            ('black_box((dex, table));\n        black_box(None).unwrap()',
             'black_box((dex, table));\n        static EMPTY: SortedMap<u64, Tier> = '
             'SortedMap::Large(BTreeMap::new());\n        Tiers { a: 0, b: 0, map: &EMPTY }')
        ]:
            assert text.count(before) == 1
            text = text.replace(before, after)
        model.write_text(text, encoding="utf-8")
        cmd = 'cargo +1.95.0 build -q -j1 --locked --offline -p mylib --example fixtures'.split()
        print('+', *cmd, flush=True)
        subprocess.run(cmd, cwd=h, env=dict(os.environ, CARGO_TARGET_DIR=str(h / 'target')), check=True)
        data = ''.join('\t'.join(map(str, case))+'\n' for case in cases)
        out = subprocess.check_output([h / 'target/debug/examples/fixtures'], input=data, text=True)
        return dict(test_helper_hash=sha(model.read_bytes()), results=out.splitlines())


if __name__ == '__main__':
    build()
