#!/usr/bin/env python3
"""Build committed harnesses by the recipes of their own packets and keep the bytes of every equal data object.

RE-002-node115-data-objects-rerun built each harness with its default settings. Many packets match their functions only
with chosen features, codegen units, compiler flags or a patched source. recipes.tsv names those recipes: `{}` in
a command is a new directory, and `objects` names the object directories in it. The comparison and the captures are
those of the earlier packet. Nothing is fetched, and no node code or harness program is run by this script.

  recipes.py [NAME...]                  build and capture; results in work/dobj/captures/<name>[.<directory>].pickle
  recipes.py --variant PACKET NAME DIR  one build variant of a packet whose cases.json lists features, units and flags
"""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(wanted):
    rerun = load(HERE.parent / 'RE-002-node115-data-objects-rerun/rerun.py', 'rerun')
    root, target = rerun.scan.ROOT, None
    rerun.build.WORK.mkdir(parents=True, exist_ok=True)
    for line in (HERE / 'recipes.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        tag, objects, command = line.split('\t')
        if wanted and tag not in wanted:
            continue
        out, start = root / f'work/dv-{tag}', time.time()     # some recipes need a directory directly under work/
        out.mkdir()
        run = subprocess.run(['bash', '-c', command.replace('{}', f'work/dv-{tag}')], cwd=root, capture_output=True, text=True,
                             env=dict(os.environ, JOBS='4', CARGO_BUILD_JOBS='4', CARGO_NET_OFFLINE='true'))
        # a recipe that stops at its final link (undefined allocator symbols) has written its objects before
        print(tag, 'status', run.returncode, f'{time.time() - start:.0f}s', flush=True)
        paths = sorted({p for pattern in objects.split(',') for p in out.glob(pattern) if p.is_dir()})
        for path in paths:
            part = [p for p in path.relative_to(out).parts if p not in ('o', 'release', 'deps', rerun.build.TRIPLE)]
            name = tag if len(paths) == 1 else '.'.join([tag, *part])
            target = target or rerun.compare.Target(rerun.scan.Node())
            print(' ', name, rerun.capture(name, [path], target), flush=True)
            target.index.clear()
        if not paths:
            print('  NO OBJECTS', repr(run.stderr[-600:]), flush=True)
        shutil.rmtree(out, ignore_errors=True)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--variant']:
        load(HERE.parent / sys.argv[2] / 'verify.py', 'variant').rebuild(sys.argv[3], Path(sys.argv[4]).resolve())
    else:
        main(sys.argv[1:])
