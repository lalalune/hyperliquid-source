#!/usr/bin/env python3
"""Build the harnesses of recipes.tsv offline and keep the bytes of every equal data object.

Environment (private CARGO_HOME, crate directory names) and comparison are those of RE-002-node115-data-objects-crate-builds and
RE-002-node115-data-objects-rerun. Every directory that holds objects after the build is compared, except those of build scripts.
Nothing is fetched, and no node code or harness program is run.

  run.py [I N]     part I of N (default all); results in work/dobj/captures/<tag>[.<directory>].pickle, finished tags in work/host-done.txt
"""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
JOBS = os.environ.get('JOBS', '2')


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def one(tag, command, rerun, target):
    out, store = ROOT / f'work/dv-{tag}', Path(f'/dev/shm/i11363-{tag}')
    store.mkdir()
    out.symlink_to(store)
    try:
        run = subprocess.run(['bash', '-c', 'ulimit -f 4000000; ' + command.replace('{}', f'work/dv-{tag}')], cwd=ROOT, timeout=2400,
                             capture_output=True, text=True, env=dict(os.environ, JOBS=JOBS, CARGO_BUILD_JOBS=JOBS, CARGO_NET_OFFLINE='true'))
        # a recipe that stops at its final link has written its objects before
        paths = sorted({p.parent for p in sorted(store.rglob('*.o'))})
        paths = [p for p in paths if '/build/' not in str(p) and '/rustc' not in str(p)]
        for path in paths[:14]:
            name = tag if len(paths) == 1 else tag + '.' + '_'.join(path.relative_to(store).parts)
            print(name, 'status', run.returncode, rerun.capture(name, [path], target), flush=True)
            target.index.clear()
        if not paths:
            print(tag, 'no objects', repr(run.stderr[-400:]), flush=True)
    finally:
        out.unlink()
        shutil.rmtree(store, ignore_errors=True)


if __name__ == '__main__':
    packet = HERE.parent / 'RE-002-node115-data-objects-crate-builds'
    load(packet / 'run.py', 'crate_builds').environment()
    rerun = load(HERE.parent / 'RE-002-node115-data-objects-rerun/rerun.py', 'rerun')
    load(HERE / 'relative.py', 'relative').patch(rerun)
    target = rerun.compare.Target(rerun.scan.Node())
    part, parts = map(int, sys.argv[1:3] or (0, 1))
    done = ROOT / 'work/host-done.txt'
    finished = set(done.read_text().split()) if done.exists() else set()
    for i, line in enumerate((HERE / 'recipes.tsv').read_text().splitlines()[1:]):
        tag, command = line.split('\t')
        if i % parts != part or tag in finished:
            continue
        one(tag, command, rerun, target)
        with done.open('a') as log:
            log.write(tag + '\n')
